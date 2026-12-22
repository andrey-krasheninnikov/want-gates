use crate::panel::{Client, Settings, Snapshot};
use crate::policy::{Network, Rule};
use crate::store::{self, Config, Store, private_read, private_write, random_id};
use crate::{API_VERSION, invalid, secure_directory, write_message};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};

mod diagnostics;
mod preview;

const PREFIX: &str = "wgates-";
pub const PROBE_TAG: &str = "wgates-probe";
pub use crate::capability::ALL as CAPABILITIES;
pub type Matrix = BTreeMap<String, BTreeMap<String, String>>;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub config: Config,
    pub profiles: BTreeMap<String, Value>,
    #[serde(default)]
    pub native: crate::native::Generations,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub port: u16,
    pub user: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_users: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connection_users: BTreeMap<String, String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    id: String,
    desired_digest: String,
    panel_digest: String,
    input: Input,
    base: Snapshot,
    candidate: Snapshot,
    proxy: Proxy,
    ingress: Vec<String>,
    #[serde(default)]
    native_intents: BTreeMap<String, String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Working {
    plan_id: String,
    config: Config,
    snapshot: Snapshot,
    proxy: Proxy,
    matrix: Matrix,
    #[serde(default)]
    prepared_digest: Option<String>,
    #[serde(default)]
    panel_digest: Option<String>,
    #[serde(default)]
    profiles: BTreeMap<String, Value>,
    #[serde(default)]
    selected: BTreeMap<String, Option<String>>,
    #[serde(default)]
    health: BTreeMap<String, crate::health::Observation>,
    #[serde(default)]
    health_error: Option<String>,
    #[serde(default)]
    native: crate::native::Generations,
    #[serde(default)]
    native_observations: BTreeMap<String, crate::native::Observation>,
    #[serde(default)]
    native_retired: crate::native::Generations,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionObservation {
    binding: String,
    observed_at: u64,
    source: String,
    results: BTreeMap<String, String>,
    #[serde(default)]
    native_context: Option<String>,
}
type ConnectionObservations = BTreeMap<String, ConnectionObservation>;
fn connection_binding(config: &Config, connection: &store::Connection) -> io::Result<String> {
    let group = config
        .groups
        .iter()
        .find(|g| g.id == connection.group_id)
        .ok_or_else(|| invalid("connection group missing"))?;
    digest(&if config.scope.is_some() {
        json!({"profile":connection.profile_ref,"group":connection.group_id,"dns":connection.dns,
                "allowed":connection.allowed_capabilities,"probes":group.probes,"names":crate::scope::names(config, connection),
                "healthcheck":group.healthcheck})
    } else {
        json!({"profile":connection.profile_ref,"group":connection.group_id,"dns":connection.dns,
                "allowed":connection.allowed_capabilities,"probes":group.probes})
    })
}
fn record_connection(
    root: &Path,
    config: &Config,
    connection: &store::Connection,
    results: BTreeMap<String, String>,
    source: &str,
    native_context: Option<String>,
) -> io::Result<()> {
    let mut records: ConnectionObservations =
        optional(&root.join("connections.json"))?.unwrap_or_default();
    records.retain(|id, _| config.connections.iter().any(|c| &c.id == id));
    records.insert(
        connection.id.clone(),
        ConnectionObservation {
            binding: connection_binding(config, connection)?,
            observed_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            source: source.into(),
            results,
            native_context,
        },
    );
    private_write(&root.join("connections.json"), &records)
}
fn connection_verification(
    config: &Config,
    connection: &store::Connection,
    record: Option<&ConnectionObservation>,
    native_context: Option<&str>,
) -> Value {
    let stale = record.is_some_and(|r| {
        connection_binding(config, connection).is_ok_and(|b| b != r.binding)
            || crate::native::is_native(&connection.protocol)
                && (native_context.is_none() || r.native_context.as_deref() != native_context)
    });
    let results = record.map(|r| &r.results);
    json!({"observed_at":record.map(|r|r.observed_at),"source":record.map(|r|&r.source),"stale":stale,
        "capabilities":crate::capability::observations(connection, results, stale),
        "dns":crate::capability::observation(if stale{"inputs_changed"}else{results.and_then(|r|r.get("dns")).map(String::as_str).unwrap_or("not_checked")})})
}
fn connection_reports(
    root: &Path,
    config: &Config,
    working: Option<&Working>,
    observations: &BTreeMap<String, crate::native::Observation>,
) -> io::Result<Value> {
    let records: ConnectionObservations =
        optional(&root.join("connections.json"))?.unwrap_or_default();
    Ok(Value::Object(
        config
            .connections
            .iter()
            .map(|c| {
                (
                    c.id.clone(),
                    connection_verification(
                        config,
                        c,
                        records.get(&c.id),
                        working
                            .and_then(|w| {
                                crate::native::verification_context(
                                    &w.native,
                                    observations,
                                    config,
                                    &c.id,
                                )
                                .ok()
                                .flatten()
                            })
                            .as_deref(),
                    ),
                )
            })
            .collect(),
    ))
}

impl Proxy {
    pub fn for_connection(&self, id: &str, group: &str) -> Self {
        Self {
            user: self
                .connection_users
                .get(id)
                .cloned()
                .unwrap_or_else(|| self.for_group(group).user),
            ..self.clone()
        }
    }
    pub fn for_group(&self, id: &str) -> Self {
        Self {
            user: self.group_users.get(id).unwrap_or(&self.user).clone(),
            ..self.clone()
        }
    }
}

pub fn digest(value: &impl Serialize) -> io::Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&private_read(path, 128 * 1024 * 1024)?)
        .map_err(|_| invalid("invalid private routing state; retain and repair it offline"))
}
fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match read(path) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub(crate) fn owned(value: &Value) -> bool {
    value["tag"]
        .as_str()
        .or_else(|| value["ruleTag"].as_str())
        .is_some_and(|s| s.starts_with(PREFIX))
}
fn managed(template: &Value) -> Value {
    json!({"dns_servers":template["dns"]["servers"].as_array().map(|a|a.iter().filter(|v|owned(v)).collect::<Vec<_>>()).unwrap_or_default(),"inbounds":template["inbounds"].as_array().map(|a|a.iter().filter(|v|owned(v)).collect::<Vec<_>>()).unwrap_or_default(),
        "outbounds":template["outbounds"].as_array().map(|a|a.iter().filter(|v|owned(v)).collect::<Vec<_>>()).unwrap_or_default(),
        "rules":template["routing"]["rules"].as_array().map(|a|a.iter().filter(|v|owned(v)).collect::<Vec<_>>()).unwrap_or_default()})
}
fn ingress(base: &Snapshot, config: &Config) -> io::Result<Vec<String>> {
    let mut tags = BTreeSet::new();
    for inbound in base
        .inbounds
        .iter()
        .filter(|v| v["enable"] == true && v["nodeId"].is_null())
        .chain(
            base.template["inbounds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| !owned(v)),
        )
    {
        if inbound["protocol"] != "vless"
            || config.scope.as_ref().is_some_and(|scope| {
                !inbound["tag"]
                    .as_str()
                    .is_some_and(|tag| scope.ingress_tags.iter().any(|selected| selected == tag))
            })
        {
            continue;
        }
        let tag = inbound["tag"]
            .as_str()
            .filter(|t| !t.is_empty() && !t.starts_with(PREFIX))
            .ok_or_else(|| invalid("VLESS ingress requires a unique non-reserved tag"))?;
        if !tags.insert(tag.to_owned()) {
            return Err(invalid("duplicate VLESS ingress tag"));
        }
        let sniffing = if let Some(s) = inbound["sniffing"].as_str() {
            if s.is_empty() {
                Value::Null
            } else {
                crate::profile::strict_json(s).map_err(|_| invalid("invalid ingress sniffing"))?
            }
        } else {
            inbound["sniffing"].clone()
        };
        if sniffing["enabled"] == true
            && sniffing["routeOnly"] != true
            && sniffing["destOverride"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        {
            return Err(invalid(
                "unsafe VLESS sniffing replaces destination IP; set routeOnly or disable sniffing in the panel",
            ));
        }
    }
    if tags.is_empty() {
        return Err(invalid("no enabled local VLESS ingress"));
    }
    if config
        .scope
        .as_ref()
        .is_some_and(|scope| scope.ingress_tags.len() != tags.len())
    {
        return Err(invalid(
            "routing scope references an unavailable VLESS ingress",
        ));
    }
    Ok(tags.into_iter().collect())
}
fn network_order(left: &(Network, &Rule), right: &(Network, &Rule)) -> std::cmp::Ordering {
    right
        .0
        .prefix
        .cmp(&left.0.prefix)
        .then_with(|| left.1.destination.cmp(&right.1.destination))
}

fn network_winner(config: &Config, address: std::net::IpAddr) -> Option<&Rule> {
    config
        .rules
        .iter()
        .filter_map(|rule| {
            Network::parse(&rule.destination)
                .ok()
                .filter(|network| network.contains(address))
                .map(|network| (network, rule))
        })
        .min_by(network_order)
        .map(|(_, rule)| rule)
}

fn winner(config: &Config, address: std::net::IpAddr) -> Option<&str> {
    network_winner(config, address).map(|rule| rule.group_id.as_str())
}
fn validate(input: &Input, base: &Snapshot, working: Option<&Working>) -> io::Result<Vec<String>> {
    if base.template["routing"]["script"]
        .as_str()
        .is_some_and(|s| !s.is_empty())
    {
        return Err(invalid(
            "routing scripts are incompatible with managed CIDR rules",
        ));
    }
    let api = &base.template["routing"]["rules"][0];
    if api["outboundTag"] != "api"
        || !api["inboundTag"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "api"))
        || api["enabled"] == false
    {
        return Err(invalid(
            "panel template requires its API rule first; re-save and reconcile it in 3x-ui before preview",
        ));
    }
    let actual = managed(&base.template);
    let expected = working
        .map(|w| managed(&w.snapshot.template))
        .unwrap_or_else(|| json!({"dns_servers":[],"inbounds":[],"outbounds":[],"rules":[]}));
    if actual != expected {
        return Err(invalid(
            "managed settings drift or reserved tag collision; reconcile before preview",
        ));
    }
    let tags = ingress(base, &input.config)?;
    for v in &base.inbounds {
        if v["tag"].as_str().is_some_and(|s| s.starts_with(PREFIX)) {
            return Err(invalid("reserved tag collision in panel inbounds"));
        }
    }
    fn external_reference(value: &Value) -> bool {
        if owned(value) {
            return false;
        }
        match value {
            Value::Object(fields) => fields.iter().any(|(key, value)| {
                let references_managed =
                    |s: &str| s.starts_with(PREFIX) || (key == "selector" && PREFIX.starts_with(s));
                (matches!(
                    key.as_str(),
                    "outboundTag" | "balancerTag" | "dialerProxy" | "fallbackTag"
                ) && value.as_str().is_some_and(|s| s.starts_with(PREFIX)))
                    || (matches!(key.as_str(), "selector" | "inboundTag")
                        && (value
                            .as_str()
                            .is_some_and(|s| s.split(',').any(references_managed))
                            || value.as_array().is_some_and(|a| {
                                a.iter().filter_map(Value::as_str).any(references_managed)
                            })))
                    || external_reference(value)
            }),
            Value::Array(items) => items.iter().any(external_reference),
            _ => false,
        }
    }
    if external_reference(&base.template)
        || base.template["routing"]["balancers"]
            .as_array()
            .is_some_and(|a| a.iter().any(owned))
    {
        return Err(invalid(
            "unmanaged settings reference reserved managed tags; reconcile the panel first",
        ));
    }
    for profile in input.profiles.values() {
        if profile.get("proxySettings").is_some()
            || profile["streamSettings"]["sockopt"]["dialerProxy"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        {
            return Err(invalid(
                "VLESS primary must be standalone; outbound chains are unavailable",
            ));
        }
    }
    if let Some(previous) = working {
        validate_staging(&previous.config, &input.config)?;
    }
    crate::scope::validate_routing(&input.config)?;
    crate::domain::validate(input, base)?;
    for group in &input.config.groups {
        group.probes.validate()?;
    }
    crate::health::validate_groups(&input.config)?;
    Ok(tags)
}
fn validate_staging(before: &Config, after: &Config) -> io::Result<()> {
    let Some(scope) = &after.scope else {
        return Ok(());
    };
    if scope.staged_group_ids.is_empty() {
        return Ok(());
    }
    if before.scope.as_ref().is_some_and(|s| {
        s.ingress_tags
            .iter()
            .any(|t| !scope.ingress_tags.contains(t))
    }) {
        return Err(invalid("keep current ingress tags while staging"));
    }
    for old in &before.rules {
        if crate::scope::staged(before, &old.group_id) {
            continue;
        }
        let same_target = |r: &Rule| r.destination == old.destination && r.port == old.port;
        if crate::scope::staged(after, &old.group_id)
            || after.rules.iter().any(|r| {
                crate::scope::staged(after, &r.group_id) && (old.id == r.id || same_target(r))
            })
            || (before.scope.is_some()
                && !after
                    .rules
                    .iter()
                    .any(|r| r.group_id == old.group_id && same_target(r)))
        {
            return Err(invalid(
                "keep active rules and groups in place while staging",
            ));
        }
    }
    Ok(())
}

fn promotions(previous: Option<&Working>, input: &Input) -> io::Result<Vec<String>> {
    let Some(w) = previous else {
        return Ok(Vec::new());
    };
    let mut expected = w.config.clone();
    let Some(scope) = &mut expected.scope else {
        return Ok(Vec::new());
    };
    let mut groups = Vec::new();
    scope.staged_group_ids.retain(|id| {
        if input.config.groups.iter().any(|g| g.id == *id)
            && !crate::scope::staged(&input.config, id)
        {
            groups.push(id.clone());
            false
        } else {
            true
        }
    });
    if groups.is_empty() {
        return Ok(groups);
    }
    expected.revision = input.config.revision;
    if digest(&expected)? != digest(&input.config)? || input.profiles != w.profiles {
        return Err(invalid(
            "apply changes while staged before promoting a group",
        ));
    }
    for group in &groups {
        if !w
            .selected
            .get(group)
            .and_then(Option::as_ref)
            .and_then(|id| w.health.get(id))
            .is_some_and(|h| h.fresh && h.available && h.reason == "verified")
        {
            return Err(invalid("promotion requires a verified staged connection"));
        }
    }
    Ok(groups)
}

fn initial_matrix(config: &Config) -> Matrix {
    config
        .groups
        .iter()
        .filter(|g| config.rules.iter().any(|r| r.group_id == g.id))
        .map(|g| {
            let mut result: BTreeMap<_, _> = CAPABILITIES
                .iter()
                .map(|c| {
                    (
                        c.to_string(),
                        match crate::domain::connection(config, g) {
                            None => "primary_missing",
                            Some(connection) => crate::capability::connection_limit(connection, c)
                                .unwrap_or_else(|| {
                                    if probe_configured(g, c)
                                        || (config.scope.is_some()
                                            && *c == "tcp_ipv4"
                                            && g.healthcheck.is_some())
                                    {
                                        "candidate"
                                    } else {
                                        "probe_missing"
                                    }
                                }),
                        }
                        .to_owned(),
                    )
                })
                .collect();
            if config.scope.is_none()
                && crate::domain::rules(config)
                    .iter()
                    .any(|(_, r)| r.group_id == g.id)
            {
                let state = if g.primary.is_none() {
                    "primary_missing"
                } else if crate::domain::connection(config, g)
                    .and_then(|c| c.dns.as_ref())
                    .is_none()
                {
                    "dns_missing"
                } else if g.probes.dns.is_none() {
                    "probe_missing"
                } else if let Some(resolver) = crate::domain::connection(config, g)
                    .and_then(|c| c.dns.as_ref())
                    .and_then(|d| crate::policy::Resolver::parse(d).ok())
                {
                    result
                        .get(&resolver.capability())
                        .map(String::as_str)
                        .filter(|reason| {
                            matches!(*reason, "configured_limit" | "protocol_limit" | "candidate")
                        })
                        .unwrap_or("dns_transport_unverified")
                } else {
                    "dns_missing"
                };
                result.insert("dns".into(), state.into());
            }
            if g.healthcheck.is_some() {
                if config.scope.is_some() {
                    result.insert("dns".into(), "healthcheck_pending".into());
                }
                for reason in result.values_mut() {
                    if !matches!(reason.as_str(), "configured_limit" | "protocol_limit") {
                        *reason = "healthcheck_pending".into();
                    }
                }
            }
            (g.id.clone(), result)
        })
        .collect()
}
fn probe_configured(group: &store::Group, capability: &str) -> bool {
    match capability {
        "tcp_ipv4" => {
            group.probes.tcp_ipv4.is_some()
                || (!group.hosts.is_empty() && group.healthcheck.is_some())
        }
        "udp_ipv4" => group.probes.udp_ipv4.is_some(),
        "tcp_ipv6" => group.probes.tcp_ipv6.is_some(),
        "udp_ipv6" => group.probes.udp_ipv6.is_some(),
        _ => false,
    }
}
fn eligibility(config: &Config) -> Value {
    let matrix = initial_matrix(config);
    let mut result = serde_json::Map::new();
    for rule in &config.rules {
        let family = Network::parse(&rule.destination)
            .ok()
            .map(|n| if n.address.is_ipv4() { "ipv4" } else { "ipv6" });
        let mut fields = serde_json::Map::new();
        for capability in CAPABILITIES
            .into_iter()
            .filter(|c| family.is_none_or(|f| c.ends_with(f)))
        {
            let reason = matrix
                .get(&rule.group_id)
                .and_then(|r| r.get(capability))
                .map(String::as_str)
                .unwrap_or("primary_missing");
            fields.insert(
                capability.to_owned(),
                json!({"reason":if reason=="candidate"{"verification_required"}else{reason}}),
            );
        }
        if family.is_none() {
            let connection = config
                .groups
                .iter()
                .find(|g| g.id == rule.group_id)
                .and_then(|g| crate::domain::connection(config, g));
            fields.insert("dns".into(), json!({"reason":matrix[&rule.group_id].get("dns"),"requires":connection.and_then(|c|c.dns.as_ref()).and_then(|d|crate::policy::Resolver::parse(d).ok()).map(|r|r.capability())}));
        }
        result.insert(rule.id.clone(), Value::Object(fields));
    }
    Value::Object(result)
}
pub(crate) fn allowed(matrix: &Matrix, group: &str, capability: &str) -> bool {
    matrix
        .get(group)
        .and_then(|c| c.get(capability))
        .is_some_and(|s| s == "verified" || s == "candidate")
}
pub(crate) fn outbound(input: &Input, id: &str, diagnostic: bool) -> Value {
    if input
        .config
        .connections
        .iter()
        .any(|c| c.id == id && crate::native::is_native(&c.protocol))
    {
        input
            .native
            .get(id)
            .map(|p| p.outbound(diagnostic))
            .unwrap_or_else(|| json!({"protocol":"blackhole","settings":{}}))
    } else {
        input.profiles[id].clone()
    }
}

fn blocking_prefix(template: &Value, rules: &[Value]) -> usize {
    let blackholes = template["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|outbound| outbound["protocol"] == "blackhole")
        .filter_map(|outbound| outbound["tag"].as_str())
        .collect::<BTreeSet<_>>();
    1 + rules
        .iter()
        .skip(1)
        .take_while(|rule| {
            rule["enabled"] == false
                || rule["ruleTag"] == "xui-dns-allow"
                || rule["outboundTag"]
                    .as_str()
                    .is_some_and(|tag| blackholes.contains(tag))
        })
        .count()
}

fn scoped_domains(input: &Input, tags: &[String], matrix: &Matrix) -> Vec<Value> {
    let mut routes = Vec::new();
    for (domain, rule) in crate::domain::rules(&input.config) {
        if crate::scope::staged(&input.config, &rule.group_id) {
            continue;
        }
        let first = routes.len();
        let group = input
            .config
            .groups
            .iter()
            .find(|group| group.id == rule.group_id)
            .unwrap();
        for protocol in ["tcp", "udp"] {
            if let Some(primary) = &group.primary
                && allowed(matrix, &group.id, &format!("{protocol}_ipv4"))
            {
                routes.push(
                    json!({"type":"field","ruleTag":format!("wgates-{}-{protocol}",rule.id),
                    "inboundTag":tags,"domain":[domain.pattern()],"network":protocol,
                    "outboundTag":format!("wgates-out-{primary}")}),
                );
            }
        }
        routes.push(
            json!({"type":"field","ruleTag":format!("wgates-{}-block",rule.id),
            "inboundTag":tags,"domain":[domain.pattern()],"outboundTag":"wgates-block"}),
        );
        if let Some(port) = rule.port {
            for route in &mut routes[first..] {
                route["port"] = json!(port.to_string());
            }
        }
    }
    routes
}

fn verify_scoped_routes(
    client: &Client,
    config: &Config,
    matrix: &Matrix,
    tags: &[String],
) -> io::Result<()> {
    for (domain, destination) in crate::domain::rules(config) {
        if crate::scope::staged(config, &destination.group_id) {
            continue;
        }
        let mut names = vec![domain.name.clone()];
        if !domain.exact {
            names.push(format!("wgates-check.{}", domain.name));
        }
        let port = destination.port.map_or(443, |p| p.get());
        let other_port = destination.port.map(|_| if port == 443 { 80 } else { 443 });
        for name in names {
            for test_port in std::iter::once(port).chain(other_port) {
                let rule = crate::domain::active_rule(config, &name, Some(test_port));
                for protocol in ["tcp", "udp"] {
                    let expected = rule.map(|rule| {
                        config
                            .groups
                            .iter()
                            .find(|g| g.id == rule.group_id)
                            .and_then(|g| g.primary.as_ref())
                            .filter(|_| {
                                allowed(matrix, &rule.group_id, &format!("{protocol}_ipv4"))
                            })
                            .map(|id| format!("wgates-out-{id}"))
                            .unwrap_or_else(|| "wgates-block".to_owned())
                    });
                    for tag in tags {
                        let observed = client.route_context(
                            tag,
                            "",
                            Some(&name),
                            None,
                            protocol,
                            test_port,
                        )?;
                        if expected.as_ref().map_or_else(
                            || observed.starts_with("wgates-"),
                            |wanted| wanted != &observed,
                        ) {
                            return Err(io::Error::other(
                                "running scoped domain selects an unexpected outbound",
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn render(
    input: &Input,
    base: &Snapshot,
    proxy: &Proxy,
    tags: &[String],
    matrix: &Matrix,
) -> io::Result<Snapshot> {
    let mut result = base.clone();
    let template = &mut result.template;
    let outbounds = template["outbounds"]
        .as_array_mut()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| invalid("panel template requires existing outbounds"))?;
    outbounds.retain(|v| !owned(v));
    if outbounds.is_empty() {
        return Err(invalid(
            "no unrelated default outbound; reconcile panel template",
        ));
    }
    outbounds.extend([
        json!({"tag":"wgates-direct","protocol":"freedom","settings":{}}),
        json!({"tag":"wgates-block","protocol":"blackhole","settings":{}}),
    ]);
    for id in input.profiles.keys() {
        let mut profile = outbound(input, id, false);
        profile["tag"] = json!(format!("wgates-out-{id}"));
        outbounds.push(profile);
        if let Some(connection) = input
            .config
            .connections
            .iter()
            .find(|c| c.id == *id && crate::native::is_native(&c.protocol))
        {
            let mut diagnostic = outbound(input, id, true);
            diagnostic["tag"] = json!(crate::native::diagnostic_tag(connection));
            outbounds.push(diagnostic);
        }
    }
    if template.get("inbounds").is_none() {
        template["inbounds"] = json!([]);
    }
    let inbounds = template["inbounds"]
        .as_array_mut()
        .ok_or_else(|| invalid("invalid template inbounds"))?;
    inbounds.retain(|v| !owned(v));
    let mut users = vec![json!({"user":proxy.user,"pass":proxy.password})];
    users.extend(
        proxy
            .group_users
            .values()
            .chain(proxy.connection_users.values())
            .map(|u| json!({"user":u,"pass":proxy.password})),
    );
    inbounds.push(json!({"tag":PROBE_TAG,"listen":"127.0.0.1","port":proxy.port,"protocol":"socks","settings":{"auth":"password","users":users,"udp":true,"ip":"127.0.0.1"}}));
    if template.get("routing").is_none() {
        template["routing"] = json!({"rules":[]});
    }
    if template["routing"].get("rules").is_none() {
        template["routing"]["rules"] = json!([]);
    }
    let previous = template["routing"]["rules"]
        .as_array()
        .ok_or_else(|| invalid("invalid panel routing rules"))?
        .iter()
        .filter(|v| !owned(v))
        .cloned()
        .collect::<Vec<_>>();
    let mut ingress = tags.to_vec();
    ingress.push(PROBE_TAG.to_owned());
    let scoped = input.config.scope.is_some();
    let prefix = if scoped {
        blocking_prefix(template, &previous)
    } else {
        1
    };
    let mut rules = previous[..prefix].to_vec();
    for connection in &input.config.connections {
        let Some(user) = proxy.connection_users.get(&connection.id) else {
            continue;
        };
        for protocol in ["tcp", "udp"] {
            for (family, network) in [(4, "0.0.0.0/0"), (6, "::/0")] {
                let permitted = crate::capability::permits_connection(
                    connection,
                    &format!("{protocol}_ipv{family}"),
                );
                rules.push(json!({"type":"field","ruleTag":format!("wgates-check-{}-{protocol}-ipv{family}",connection.id),"inboundTag":[PROBE_TAG],"user":[user],"network":protocol,"ip":[network],"outboundTag":if permitted{crate::native::diagnostic_tag(connection)}else{"wgates-block".into()}}));
            }
        }
        if let Some(names) = crate::scope::names(&input.config, connection) {
            let patterns = names
                .destinations
                .iter()
                .map(|name| crate::policy::Domain::parse(name).map(|d| d.pattern()))
                .collect::<io::Result<Vec<_>>>()?;
            rules.push(json!({"type":"field","ruleTag":format!("wgates-check-{}-name",connection.id),"inboundTag":[PROBE_TAG],"user":[user],"domain":patterns,"network":"tcp","outboundTag":crate::native::diagnostic_tag(connection)}));
        }
        rules.push(json!({"type":"field","ruleTag":format!("wgates-check-{}-block",connection.id),"inboundTag":[PROBE_TAG],"user":[user],"outboundTag":"wgates-block"}));
    }
    for (group_id, user) in &proxy.group_users {
        let group = input
            .config
            .groups
            .iter()
            .find(|g| &g.id == group_id)
            .unwrap();
        for protocol in ["tcp", "udp"] {
            for (family, network) in [(4, "0.0.0.0/0"), (6, "::/0")] {
                let primary = group
                    .primary
                    .as_ref()
                    .filter(|_| allowed(matrix, group_id, &format!("{protocol}_ipv{family}")));
                rules.push(json!({"type":"field","ruleTag":format!("wgates-probe-{group_id}-{protocol}-ipv{family}"),"inboundTag":[PROBE_TAG],"user":[user],"network":protocol,"ip":[network],"outboundTag":primary.map(|id|format!("wgates-out-{id}")).unwrap_or_else(||"wgates-block".into())}));
            }
        }
        rules.push(json!({"type":"field","ruleTag":format!("wgates-probe-{group_id}-block"),"inboundTag":[PROBE_TAG],"user":[user],"outboundTag":"wgates-block"}));
    }
    if scoped {
        rules.extend(scoped_domains(input, tags, matrix));
    } else {
        rules.extend(crate::domain::render(input, template, &ingress, matrix)?);
    }
    let mut ordered = input
        .config
        .rules
        .iter()
        .filter_map(|r| Network::parse(&r.destination).ok().map(|n| (n, r)))
        .collect::<Vec<_>>();
    ordered.sort_by(network_order);
    for (network, rule) in ordered {
        let group = input
            .config
            .groups
            .iter()
            .find(|g| g.id == rule.group_id)
            .unwrap();
        for protocol in ["tcp", "udp"] {
            let capability = format!(
                "{protocol}_ipv{}",
                if network.address.is_ipv4() { 4 } else { 6 }
            );
            if let Some(primary) = &group.primary
                && allowed(matrix, &group.id, &capability)
            {
                rules.push(json!({"type":"field","ruleTag":format!("wgates-{}-{protocol}",rule.id),"inboundTag":ingress,"ip":[rule.destination],"network":protocol,"outboundTag":format!("wgates-out-{primary}")}));
            }
        }
        rules.push(json!({"type":"field","ruleTag":format!("wgates-{}-block",rule.id),"inboundTag":ingress,"ip":[rule.destination],"outboundTag":"wgates-block"}));
    }
    if !scoped {
        rules.push(json!({"type":"field","ruleTag":"wgates-unmatched","inboundTag":ingress,"outboundTag":"wgates-direct"}));
    }
    rules.extend(previous.into_iter().skip(prefix));
    template["routing"]["rules"] = json!(rules);
    if !scoped {
        crate::domain::normalise_panel_dns(template)?;
    } else if let Some(servers) = template
        .get_mut("dns")
        .and_then(|dns| dns.get_mut("servers"))
        .and_then(Value::as_array_mut)
    {
        let count = servers.len();
        servers.retain(|server| !owned(server));
        if servers.len() != count {
            // The panel rebuilds its private DNS exception when managed servers disappear.
            crate::domain::normalise_panel_dns(template)?;
        }
    }
    Ok(result)
}

#[derive(Clone, Copy)]
struct PanelBackoff {
    due: std::time::Instant,
    step: usize,
}

pub struct Service {
    root: PathBuf,
    busy: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    health_due: BTreeMap<String, std::time::Instant>,
    panel_backoff: Arc<std::sync::Mutex<Option<PanelBackoff>>>,
    active_plan: Option<String>,
    reload_health: bool,
    native: crate::native::Client,
    events: diagnostics::Events,
    xray: PathBuf,
}
impl Service {
    pub fn new(
        state: &Path,
        stopping: Arc<AtomicBool>,
        native_socket: &Path,
        xray: &Path,
    ) -> io::Result<Self> {
        let root = state.join("routing");
        match std::fs::symlink_metadata(&root) {
            Ok(_) => secure_directory(&root, 0o700, 0o077)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut health_due = BTreeMap::new();
        let working: Option<Working> = optional(&root.join("working.json")).unwrap_or(None);
        let active_plan = working.as_ref().map(|w| w.plan_id.clone());
        if let Some(mut working) = working {
            if !working.health.is_empty() {
                for record in working.health.values_mut() {
                    record.successes = 0;
                    record.failures = 0;
                    record.fresh = false;
                    record.reason = "awaiting_probe".into();
                }
                private_write(&root.join("working.json"), &working)?;
            }
            for group in &working.config.groups {
                if group.healthcheck.is_some() {
                    health_due.insert(group.id.clone(), std::time::Instant::now());
                }
            }
        }
        Ok(Self {
            root,
            busy: Arc::new(AtomicBool::new(false)),
            stopping,
            worker: None,
            health_due,
            panel_backoff: Arc::default(),
            active_plan,
            reload_health: true,
            native: crate::native::Client::new(native_socket),
            events: diagnostics::Events::default(),
            xray: xray.to_owned(),
        })
    }
    fn panel_retry_in_seconds(&self) -> Option<u64> {
        self.panel_backoff.lock().unwrap().map(|retry| {
            retry
                .due
                .saturating_duration_since(std::time::Instant::now())
                .as_secs()
        })
    }

    pub fn busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed)
    }
    pub fn reap(&mut self) {
        if self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            let _ = self.worker.take().unwrap().join();
            self.reload_health = true;
        }
    }
    pub fn finish(&mut self) {
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
    pub fn dispatch(
        &mut self,
        request: &Value,
        store: &Store,
        stream: &UnixStream,
    ) -> io::Result<Option<Value>> {
        let command = store::text(&request["command"])?;
        let fields: &[&str] = match command {
            "panel.configure" => &["settings"],
            "panel.preflight" => &[],
            "routing.preview" | "routing.status" => &["summary"],
            "routing.apply" | "routing.recover" => &["plan_id"],
            "routing.diagnose" => &["destination", "capability", "probe", "port"],
            "routing.logs" => &["limit"],
            "connection.verify" => &["id"],
            "connection.login" => &["id", "expected_revision", "credentials", "remember"],
            "connection.adapter" => &["protocol"],
            "connection.auth-status"
            | "connection.logout"
            | "connection.restart"
            | "connection.forget-auth" => &["id", "expected_revision"],
            _ => return Err(invalid("unsupported routing command")),
        };
        if request.as_object().is_none_or(|m| {
            m.keys()
                .any(|k| k != "api_version" && k != "command" && !fields.contains(&k.as_str()))
        }) {
            return Err(invalid("unexpected local API request field"));
        }
        if matches!(
            command,
            "connection.login"
                | "connection.auth-status"
                | "connection.logout"
                | "connection.restart"
                | "connection.forget-auth"
        ) {
            let working = optional::<Working>(&self.root.join("working.json"))?;
            let connection = store
                .config()
                .connections
                .iter()
                .find(|c| request["id"] == c.id)
                .ok_or_else(|| invalid("connection not found"))?;
            if request
                .get("expected_revision")
                .is_some_and(|revision| revision.as_u64() != Some(connection.revision))
            {
                return Err(invalid(
                    "revision conflict; inspect the connection and retry",
                ));
            }
            if !crate::native::is_native(&connection.protocol) {
                return Err(invalid(
                    "native session operations require OpenVPN, Forti, WireGuard or NetBird",
                ));
            }
            if connection.protocol == "wireguard"
                && matches!(command, "connection.login" | "connection.forget-auth")
            {
                return Err(invalid(
                    "WireGuard keys are managed through connection update and apply",
                ));
            }
            if working.as_ref().is_none_or(|w| {
                !w.config.connections.iter().any(|c| {
                    c.id == connection.id
                        && (c.profile_ref == connection.profile_ref
                            || command == "connection.logout"
                                && c.protocol == "wireguard"
                                && connection.protocol == "wireguard")
                })
            }) {
                return Err(invalid(
                    "native authentication requires a current routing preview and apply",
                ));
            }
        }
        if command == "routing.logs" {
            return self.events.list(request.get("limit")).map(Some);
        }
        if command == "routing.diagnose" {
            return self.diagnose(request, &crate::scope::effective(store.config()), stream);
        }
        if command == "routing.status" {
            let busy = self.busy();
            let summary = request.get("summary").map_or(Ok(false), |value| {
                value
                    .as_bool()
                    .ok_or_else(|| invalid("summary must be a boolean"))
            })?;
            let mut saved: Value = optional(&self.root.join("status.json"))?
                .unwrap_or(json!({"state":"unapplied","running_revision":null}));
            if let Some(error) = saved.get_mut("runtime_verification_error")
                && error.is_string()
            {
                *error = json!("runtime_verification_failed");
            }
            if let Some(groups) = saved.get_mut("capabilities").and_then(Value::as_object_mut) {
                for reasons in groups.values_mut().filter_map(Value::as_object_mut) {
                    for reason in reasons.values_mut() {
                        *reason = json!(
                            reason
                                .as_str()
                                .map_or("unknown", crate::capability::public_reason)
                        );
                    }
                }
            }
            let working: Option<Working> = optional(&self.root.join("working.json"))?;
            if summary {
                let journal = optional::<Journal>(&self.root.join("journal.json"))?;
                let recovery = journal.as_ref().filter(|journal| !busy && pending(journal));
                let observed_digest = working.as_ref().and_then(|working| {
                    let saved_digest = saved["saved_digest"].as_str()?;
                    (!busy
                        && recovery.is_none()
                        && saved["mismatch"] == false
                        && saved["plan_id"] == working.plan_id
                        && saved["running_revision"] == working.config.revision
                        && digest(&working.snapshot).is_ok_and(|current| current == saved_digest))
                    .then(|| working.observation_token().ok())
                    .flatten()
                });
                return Ok(Some(json!({"data":{
                    "desired_revision":store.config().revision,"busy":busy,
                    "recovery_required":recovery.is_some(),"recovery_plan_id":recovery.map(|journal|&journal.plan.id),
                    "observed_digest":observed_digest,"health_error":working.as_ref().and_then(|w|w.health_error.as_deref()).map(diagnostics::health_problem),
                    "last_observation":{
                        "state":saved["state"],"running_revision":saved["running_revision"],
                        "mismatch":saved["mismatch"],"observed_at":if !busy {saved["observed_at"].clone()}else{Value::Null}
                    }
                }})));
            }
            let retired: Vec<_> = working
                .as_ref()
                .map(|w| {
                    w.native_retired
                        .values()
                        .map(|p| json!({"connection_id":p.id,"generation":p.generation}))
                        .collect()
                })
                .unwrap_or_default();
            let observations = working
                .as_ref()
                .and_then(|w| crate::native::observe(&self.native, &w.native).ok())
                .unwrap_or_default();
            return Ok(Some(
                json!({"data":{"native_retained":retired,"desired_revision":store.config().revision,"busy":self.busy(),"recovery_required":optional::<Journal>(&self.root.join("journal.json"))?.as_ref().is_some_and(pending) && !self.busy(),"last_observation":saved,"health_schedule":self.health_due.iter().map(|(group,due)|json!({"group_id":group,"due_in_seconds":due.saturating_duration_since(std::time::Instant::now()).as_secs(),"overdue_seconds":std::time::Instant::now().saturating_duration_since(*due).as_secs()})).collect::<Vec<_>>(),"health":working.as_ref().map(|w|w.health_report(&observations, self.panel_retry_in_seconds())),"connection_verifications":connection_reports(&self.root,store.config(),working.as_ref(),&observations).unwrap_or_else(|_|json!({"state":"unknown","reason":"observation_state_unreadable"}))}}),
            ));
        }
        if self.busy() {
            return Err(io::Error::other(
                "routing operation in progress; configuration writes are locked",
            ));
        }
        secure_directory(&self.root, 0o700, 0o077)?;
        std::fs::File::open(self.root.parent().unwrap())?.sync_all()?;
        if command == "panel.configure" {
            if optional::<Journal>(&self.root.join("journal.json"))?
                .as_ref()
                .is_some_and(pending)
            {
                return Err(invalid(
                    "unfinished apply must be recovered before changing panel credentials",
                ));
            }
            let settings: Settings = serde_json::from_value(request["settings"].clone())
                .map_err(|_| invalid("invalid panel settings"))?;
            settings.validate()?;
            private_write(&self.root.join("panel.json"), &settings)?;
            return Ok(Some(json!({"data":{"configured":true}})));
        }
        let input = store.routing_input()?;
        let native = self.native.clone();
        let root = self.root.clone();
        let command = command.to_owned();
        let request = request.clone();
        let stopping = self.stopping.clone();
        let xray = self.xray.clone();
        self.launch(stream, command.clone(), move || {
            execute(&root, &command, &request, input, stopping, &native, &xray)
        })
    }

    fn launch(
        &mut self,
        stream: &UnixStream,
        operation: String,
        task: impl FnOnce() -> io::Result<Value> + Send + 'static,
    ) -> io::Result<Option<Value>> {
        let mut stream = stream.try_clone()?;
        let busy = self.busy.clone();
        let events = self.events.clone();
        busy.store(true, Ordering::Relaxed);
        let worker = thread::Builder::new()
            .name("routing".to_owned())
            .spawn(move || {
                struct Guard(Arc<AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Relaxed);
                    }
                }
                let _guard = Guard(busy);
                let result = task();
                events.record(&operation, diagnostics::event_outcome(&result));
                let response = match result {
                    Ok(data) => json!({"api_version":API_VERSION,"data":data}),
                    Err(e) => json!({"api_version":API_VERSION,"error":e.to_string()}),
                };
                let _ = write_message(&mut stream, &response);
            });
        match worker {
            Ok(worker) => {
                self.worker = Some(worker);
                Ok(None)
            }
            Err(e) => {
                self.busy.store(false, Ordering::Relaxed);
                Err(e)
            }
        }
    }
}
fn check_native_xray(
    native: &crate::native::Client,
    panel_status: &Value,
    protocols: Value,
) -> io::Result<()> {
    let status = native.call(json!({"command":"preflight","protocols":protocols}))?;
    if status["xray"] != panel_status["xray_version"] {
        return Err(invalid(
            "native runtime and the panel must use the same supported Xray version",
        ));
    }
    Ok(())
}

fn execute(
    root: &Path,
    command: &str,
    request: &Value,
    mut input: Input,
    stopping: Arc<AtomicBool>,
    native: &crate::native::Client,
    xray: &Path,
) -> io::Result<Value> {
    if command == "connection.adapter" {
        let protocol = store::text(&request["protocol"])?;
        if protocol == "vless" {
            return Ok(json!({"available":true,"reason":"VLESS is available"}));
        }
        if !crate::native::is_native(protocol) {
            return Ok(
                json!({"available":false,"reason":"This protocol has no Want Gates adapter"}),
            );
        }
        return Ok(
            match native.call(json!({"command":"preflight","protocols":[protocol]})) {
                Ok(_) => json!({"available":true,"reason":"Native prerequisites are available"}),
                Err(err) if crate::native::unavailable(&err) => {
                    json!({"available":false,"reason":"The native service is unavailable"})
                }
                Err(_) => {
                    json!({"available":false,"reason":"Native prerequisites are unavailable. Check the adapter and Xray installation"})
                }
            },
        );
    }
    if matches!(
        command,
        "connection.login"
            | "connection.auth-status"
            | "connection.logout"
            | "connection.restart"
            | "connection.forget-auth"
    ) {
        let working: Working = read(&root.join("working.json"))?;
        let prepared = working
            .native
            .get(store::text(&request["id"])?)
            .ok_or_else(|| {
                invalid("native authentication requires a current routing preview and apply")
            })?;
        let mut operation = json!({"command":command.strip_prefix("connection.").unwrap(),"generation":prepared.generation});
        for field in ["credentials", "remember"] {
            if let Some(value) = request.get(field) {
                operation[field] = value.clone();
            }
        }
        return native.call(operation);
    }
    let settings: Settings = read(&root.join("panel.json"))?;
    let panel_digest = digest(&settings)?;
    let client = Client::new(settings, stopping)?;
    if command == "panel.preflight" {
        let status = client.running()?;
        client.read()?;
        return Ok(status);
    }
    if command == "connection.verify" {
        if optional::<Journal>(&root.join("journal.json"))?
            .as_ref()
            .is_some_and(pending)
        {
            return Err(invalid(
                "unfinished apply requires routing recover before verification",
            ));
        }
        let connection = input
            .config
            .connections
            .iter()
            .find(|c| request["id"] == c.id)
            .ok_or_else(|| invalid("connection not found"))?;
        let working: Option<Working> = optional(&root.join("working.json"))?;
        let working = working
            .filter(|w| {
                w.prepared_digest
                    .as_ref()
                    .is_some_and(|d| crate::native::desired_digest(&input).is_ok_and(|v| &v == d))
                    && w.panel_digest.as_ref() == Some(&panel_digest)
                    && w.proxy.connection_users.contains_key(&connection.id)
            })
            .ok_or_else(|| {
                invalid("connection verification requires a current routing preview and apply")
            })?;
        client.running()?;
        if client.read()? != working.snapshot {
            return Err(invalid(
                "observed panel drift; preview and apply before verification",
            ));
        }
        let native_observations = crate::native::observe(native, &working.native)?;
        let effective = crate::native::effective(&input.config, &native_observations);
        let effective_connection = effective
            .connections
            .iter()
            .find(|c| c.id == connection.id)
            .unwrap();
        let results =
            crate::probe::connection(&client, &effective, effective_connection, &working.proxy)?;
        if client.read()? != working.snapshot {
            return Err(invalid(
                "observed panel drift during verification; observations were not saved",
            ));
        }
        record_connection(
            root,
            &input.config,
            connection,
            results,
            "connection",
            crate::native::verification_context(
                &working.native,
                &native_observations,
                &input.config,
                &connection.id,
            )?,
        )?;
        let working: Option<Working> = optional(&root.join("working.json"))?;
        let observations = working
            .as_ref()
            .and_then(|w| crate::native::observe(native, &w.native).ok())
            .unwrap_or_default();
        let reports = connection_reports(root, &input.config, working.as_ref(), &observations)?;
        return Ok(
            json!({"connection_id":connection.id,"verification":reports[&connection.id],"policy_effect":"observations_only"}),
        );
    }
    if command == "routing.preview" {
        let summary = request.get("summary").map_or(Ok(false), |value| {
            value
                .as_bool()
                .ok_or_else(|| invalid("summary must be a boolean"))
        })?;
        if let Some(journal) = optional::<Journal>(&root.join("journal.json"))?
            && pending(&journal)
        {
            return Err(invalid(
                "unfinished apply requires routing recover before another preview",
            ));
        }
        let panel_status = client.running()?;
        let base = client.read()?;
        let working: Option<Working> = optional(&root.join("working.json"))?;
        let ingress = validate(&input, &base, working.as_ref())?;
        promotions(working.as_ref(), &input)?;
        let mut proxy = match working {
            Some(w) => w.proxy,
            None => Proxy {
                port: TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(),
                user: random_id()?,
                password: random_id()?,
                group_users: BTreeMap::new(),
                connection_users: BTreeMap::new(),
            },
        };
        proxy
            .group_users
            .retain(|id, _| input.config.rules.iter().any(|r| &r.group_id == id));
        for group in input
            .config
            .groups
            .iter()
            .filter(|g| input.config.rules.iter().any(|r| r.group_id == g.id))
        {
            if !proxy.group_users.contains_key(&group.id) {
                proxy.group_users.insert(group.id.clone(), random_id()?);
            }
        }
        proxy
            .connection_users
            .retain(|id, _| input.config.connections.iter().any(|c| &c.id == id));
        for connection in &input.config.connections {
            if !proxy.connection_users.contains_key(&connection.id) {
                proxy
                    .connection_users
                    .insert(connection.id.clone(), random_id()?);
            }
        }
        let candidate = render(
            &input,
            &base,
            &proxy,
            &ingress,
            &initial_matrix(&input.config),
        )?;
        let previous: Option<Working> = optional(&root.join("working.json"))?;
        let mut native_intents = BTreeMap::new();
        let mut protocols = BTreeSet::new();
        for connection in input
            .config
            .connections
            .iter()
            .filter(|c| crate::native::is_native(&c.protocol))
        {
            let names_digest = crate::native::names_digest(&input.config, connection)?;
            let generation = previous
                .as_ref()
                .and_then(|w| {
                    w.config
                        .connections
                        .iter()
                        .find(|old| {
                            old.id == connection.id && old.profile_ref == connection.profile_ref
                        })
                        .and_then(|_| w.native.get(&connection.id))
                        .filter(|prepared| prepared.names_digest == names_digest)
                })
                .map(|p| p.generation.clone());
            let generation = match generation {
                Some(generation) => generation,
                None => {
                    protocols.insert(&connection.protocol);
                    random_id()?
                }
            };
            native_intents.insert(connection.id.clone(), generation);
        }
        if !native_intents.is_empty() {
            check_native_xray(native, &panel_status, json!(protocols))?;
        }
        let plan = Plan {
            id: random_id()?,
            desired_digest: crate::native::desired_digest(&input)?,
            panel_digest,
            input,
            base,
            candidate,
            proxy,
            ingress,
            native_intents,
        };
        private_write(&root.join("plan.json"), &plan)?;
        if summary {
            return Ok(preview::summary(&plan, previous.as_ref()));
        }
        return Ok(
            json!({"plan_id":plan.id,"desired_revision":plan.input.config.revision,"ingress":plan.ingress,"rules":plan.input.config.rules,
            "staged_group_ids":plan.input.config.scope.as_ref().map(|s|&s.staged_group_ids).cloned().unwrap_or_default(),
            "dns":crate::domain::describe(&plan.input.config),"panel_dns_rules":plan.candidate.template["routing"]["rules"].as_array().map(|a|a.iter().filter(|v|v["ruleTag"]=="xui-dns-allow").collect::<Vec<_>>()),"capabilities":"conditional_on_runtime_probes","prepared_connections":plan.input.config.connections.iter().map(|c|&c.id).collect::<Vec<_>>(),"eligibility":eligibility(&plan.input.config),"automatic_groups":plan.input.config.groups.iter().filter(|g|g.healthcheck.is_some()).map(|g|json!({"group_id":g.id,"primary":g.primary,"fallbacks":g.fallbacks,"healthcheck":g.healthcheck})).collect::<Vec<_>>(),"unmatched":if plan.input.config.scope.is_some(){"panel"}else{"direct"},"unverified":"blocked","sessions_may_interrupt":true}),
        );
    }
    if command == "routing.recover" {
        let mut journal: Journal = read(&root.join("journal.json"))?;
        if request["plan_id"].as_str() != Some(&journal.plan.id)
            || journal.plan.panel_digest != panel_digest
        {
            return Err(invalid("recovery plan or panel identity does not match"));
        }
        if journal.phase == "complete" {
            return Err(invalid(
                "completed apply cannot be recovered; create a new preview",
            ));
        }
        return recover(root, &client, &mut journal, native);
    }
    let plan: Plan = read(&root.join("plan.json"))?;
    if request["plan_id"].as_str() != Some(&plan.id) {
        return Err(invalid("unknown or superseded plan; preview again"));
    }
    if crate::native::desired_digest(&input)? != plan.desired_digest
        || panel_digest != plan.panel_digest
    {
        return Err(invalid(
            "desired state or panel credentials changed; preview again",
        ));
    }
    if let Some(journal) = optional::<Journal>(&root.join("journal.json"))?
        && pending(&journal)
    {
        return Err(invalid(
            "unfinished apply requires routing recover before another apply",
        ));
    }
    if input
        .config
        .connections
        .iter()
        .any(|c| !plan.proxy.connection_users.contains_key(&c.id))
    {
        return Err(invalid(
            "plan predates connection verification; preview again; no changes applied",
        ));
    }
    let previous: Option<Working> = optional(&root.join("working.json"))?;
    if let Some(w) = &previous
        && w.plan_id == plan.id
    {
        verify(
            &client,
            &w.snapshot,
            &w.effective_config(),
            &w.proxy,
            &w.matrix,
            &plan.ingress,
            Some(&w.health),
        )?;
        return Ok(observation(&plan.id, &w.config, &w.snapshot, &w.matrix));
    }
    let panel_status = client.running()?;
    if !plan.native_intents.is_empty() {
        check_native_xray(native, &panel_status, json!([]))?;
    }
    if client.read()? != plan.base {
        return Err(invalid(
            "observed panel drift; preview again; no changes applied",
        ));
    }
    let promoting = promotions(previous.as_ref(), &input)?;
    if !promoting.is_empty()
        && let Some(w) = &previous
    {
        if w.snapshot != plan.base
            || plan.native_intents.len() != w.native.len()
            || plan.native_intents.iter().any(|(id, generation)| {
                w.native.get(id).is_none_or(|p| &p.generation != generation)
            })
        {
            return Err(invalid(
                "staged runtime changed; reapply staged configuration",
            ));
        }
        input.native = w.native.clone();
    }
    let mut journal = Journal {
        plan,
        submitted: Vec::new(),
        previous,
        phase: "applying".to_owned(),
    };
    private_write(&root.join("journal.json"), &journal)?;
    private_write(
        &root.join("status.json"),
        &json!({"state":"applying","plan_id":journal.plan.id,"desired_revision":input.config.revision,"running_revision":journal.previous.as_ref().map(|w|w.config.revision)}),
    )?;
    let result = (|| -> io::Result<Value> {
        for connection in input
            .config
            .connections
            .iter()
            .filter(|c| promoting.is_empty() && crate::native::is_native(&c.protocol))
        {
            let generation = journal
                .plan
                .native_intents
                .get(&connection.id)
                .ok_or_else(|| invalid("plan predates native preparation; preview again"))?;
            let mut request = json!({"command":"prepare","id":connection.id,"generation":generation,"profile":input.profiles[&connection.id]});
            if let Some(names) = crate::scope::names(&input.config, connection) {
                request["names"] = json!(names);
            }
            let value = native.call(request)?;
            let prepared: crate::native::Prepared =
                serde_json::from_value(value).map_err(|_| invalid("invalid native preparation"))?;
            if prepared.id != connection.id
                || prepared.generation != *generation
                || prepared.profile_digest != digest(&input.profiles[&connection.id])?
                || prepared.names_digest != crate::native::names_digest(&input.config, connection)?
            {
                return Err(invalid(
                    "native preparation does not match requested profile",
                ));
            }
            input.native.insert(connection.id.clone(), prepared);
            journal.plan.input.native = input.native.clone();
            private_write(&root.join("journal.json"), &journal)?;
        }
        let mut native_observations = crate::native::observe(native, &input.native)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while native_observations
            .values()
            .any(|o| o.authentication == "connecting")
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
            native_observations = crate::native::observe(native, &input.native)?;
        }
        let effective_input = Input {
            config: crate::native::effective(&input.config, &native_observations),
            ..input.clone()
        };
        journal.plan.candidate = render(
            &effective_input,
            &journal.plan.base,
            &journal.plan.proxy,
            &journal.plan.ingress,
            &initial_matrix(&effective_input.config),
        )?;
        private_write(&root.join("journal.json"), &journal)?;
        // Promotion reuses the staged probe routes. Keep current ingress live until checks pass.
        let candidate = if promoting.is_empty() {
            let candidate = journal.plan.candidate.clone();
            submit(root, &client, &mut journal, &candidate)?;
            wait_routes(
                &client,
                &effective_input.config,
                &initial_matrix(&effective_input.config),
                &journal.plan.ingress,
            )?;
            candidate
        } else {
            journal.plan.base.clone()
        };
        let mut legacy = effective_input.config.clone();
        legacy.rules.retain(|r| {
            !input
                .config
                .groups
                .iter()
                .any(|g| g.id == r.group_id && g.healthcheck.is_some())
        });
        legacy.rules.retain(|rule| {
            effective_input
                .config
                .groups
                .iter()
                .find(|g| g.id == rule.group_id)
                .and_then(|g| crate::domain::connection(&effective_input.config, g))
                .is_none_or(|c| !crate::native::is_native(&c.protocol))
        });
        let mut matrix = crate::probe::check(&client, &legacy, &journal.plan.proxy, None)?;
        for group in effective_input.config.groups.iter().filter(|g| {
            g.healthcheck.is_none()
                && effective_input
                    .config
                    .rules
                    .iter()
                    .any(|r| r.group_id == g.id)
        }) {
            if let Some(connection) = crate::domain::connection(&effective_input.config, group)
                && crate::native::is_native(&connection.protocol)
            {
                let mut results = if let Some(reason) =
                    crate::native::readiness(connection, &native_observations)
                {
                    crate::native::blocked(connection, reason, false)
                } else {
                    crate::probe::connection(
                        &client,
                        &effective_input.config,
                        connection,
                        &journal.plan.proxy,
                    )?
                };
                if !crate::domain::rules(&effective_input.config)
                    .iter()
                    .any(|(_, r)| r.group_id == group.id)
                {
                    results.remove("dns");
                }
                matrix.insert(group.id.clone(), results);
            }
        }
        let mut health = BTreeMap::new();
        let mut verifications = BTreeMap::new();
        for connection in &effective_input.config.connections {
            let group = input
                .config
                .groups
                .iter()
                .find(|g| g.id == connection.group_id)
                .unwrap();
            if let Some(policy) = &group.healthcheck {
                let (admitted, results) = if let Some(reason) =
                    crate::native::readiness(connection, &native_observations)
                {
                    (
                        crate::native::blocked(connection, reason, false),
                        crate::native::blocked(connection, reason, true),
                    )
                } else {
                    (
                        crate::probe::connection(
                            &client,
                            &effective_input.config,
                            connection,
                            &journal.plan.proxy,
                        )?,
                        crate::probe::health(
                            &client,
                            &effective_input.config,
                            connection,
                            &journal.plan.proxy,
                        )?,
                    )
                };
                verifications.insert(connection.id.clone(), admitted.clone());
                let mut record = crate::health::Observation {
                    admitted: admitted.clone(),
                    was_down: crate::native::is_native(&connection.protocol)
                        && journal.previous.as_ref().is_some_and(|previous| {
                            previous.native.contains_key(&connection.id)
                                && previous
                                    .native_observations
                                    .get(&connection.id)
                                    .zip(native_observations.get(&connection.id))
                                    .is_none_or(|(old, current)| {
                                        old.session != current.session || old.dns != current.dns
                                    })
                        }),
                    ..Default::default()
                };
                if let Some(previous) = &journal.previous
                    && let Some(old_connection) = previous
                        .config
                        .connections
                        .iter()
                        .find(|c| c.id == connection.id)
                    && let Some(old_group) =
                        previous.config.groups.iter().find(|g| g.id == group.id)
                    && connection_binding(&previous.config, old_connection)?
                        == connection_binding(&effective_input.config, connection)?
                    && digest(&old_group.healthcheck)? == digest(&group.healthcheck)?
                    && (!crate::native::is_native(&connection.protocol)
                        || previous
                            .native_observations
                            .get(&connection.id)
                            .zip(native_observations.get(&connection.id))
                            .is_some_and(|(old, current)| {
                                old.session == current.session
                                    && old.dns == current.dns
                                    && crate::native::probe_ready(&current.authentication)
                            }))
                    && let Some(old) = previous.health.get(&connection.id)
                {
                    record = old.clone();
                    let mut retained = policy.required_capabilities.clone();
                    retained.push("dns".into());
                    if let Some(server) = &connection.dns {
                        retained.push(crate::policy::Resolver::parse(server)?.capability());
                    }
                    record
                        .admitted
                        .extend(admitted.into_iter().filter(|(c, _)| !retained.contains(c)));
                }
                record.record(results, policy);
                health.insert(connection.id.clone(), record);
            }
        }
        let selected = select(&input.config, &health);
        if !promoting.is_empty()
            && let Some(w) = &journal.previous
        {
            let latest = crate::native::observe(native, &input.native)?;
            for group in &promoting {
                let id = w.selected[group].as_ref().unwrap();
                if selected.get(group) != w.selected.get(group)
                    || health.get(id).is_none_or(|h| h.reason != "verified")
                    || w.native_observations
                        .get(id)
                        .zip(native_observations.get(id))
                        .is_none_or(|(old, now)| {
                            old.session != now.session
                                || old.dns != now.dns
                                || !now.admitted
                                || latest.get(id).is_none_or(|end| {
                                    !end.admitted
                                        || now.session != end.session
                                        || now.netbird_runtime_changed(end)
                                })
                        })
                {
                    return Err(invalid(
                        "staged session or health changed; verify before promotion",
                    ));
                }
            }
        }
        let effective = effective_config(&effective_input.config, &selected);
        select_matrix(&input.config, &selected, &health, &mut matrix);
        let final_snapshot = render(
            &Input {
                config: effective.clone(),
                profiles: input.profiles.clone(),
                native: input.native.clone(),
            },
            &journal.plan.base,
            &journal.plan.proxy,
            &journal.plan.ingress,
            &matrix,
        )?;
        if final_snapshot != candidate {
            submit(root, &client, &mut journal, &final_snapshot)?;
        }
        crate::native::admit(
            native,
            &input.native,
            &native_observations,
            &effective,
            &matrix,
            || check_native_xray(native, &client.wait_running()?, json!([])),
        )?;
        verify(
            &client,
            &final_snapshot,
            &effective,
            &journal.plan.proxy,
            &matrix,
            &journal.plan.ingress,
            Some(&health),
        )?;
        if native_observations
            .iter()
            .any(|(id, state)| crate::native::should_admit(id, state, &effective, &matrix))
        {
            check_native_xray(native, &client.wait_running()?, json!([]))?;
        }
        let probe_handlers = diagnostics::capture_handlers(xray, &client, &final_snapshot)?;
        let mut working = Working {
            plan_id: journal.plan.id.clone(),
            config: input.config.clone(),
            snapshot: final_snapshot.clone(),
            proxy: journal.plan.proxy.clone(),
            matrix,
            prepared_digest: Some(crate::native::desired_digest(&input)?),
            panel_digest: Some(panel_digest.clone()),
            profiles: input.profiles.clone(),
            selected,
            health,
            health_error: None,
            native: input.native.clone(),
            native_observations,
            native_retired: journal
                .previous
                .as_ref()
                .map(|w| {
                    w.native_retired
                        .iter()
                        .chain(w.native.iter())
                        .filter(|(_, p)| {
                            !input
                                .native
                                .values()
                                .any(|current| current.generation == p.generation)
                        })
                        .map(|(_, p)| (p.generation.clone(), p.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        };
        let mut report = observation(
            &working.plan_id,
            &working.config,
            &working.snapshot,
            &working.matrix,
        );
        for connection in &input.config.connections {
            if let Some(results) = verifications.get(&connection.id) {
                record_connection(
                    root,
                    &input.config,
                    connection,
                    results.clone(),
                    "apply",
                    crate::native::verification_context(
                        &working.native,
                        &working.native_observations,
                        &input.config,
                        &connection.id,
                    )?,
                )?;
            }
        }
        let effective = working.effective_config();
        for group in effective.groups.iter().filter(|g| g.healthcheck.is_none()) {
            if let Some(connection) = crate::domain::connection(&input.config, group)
                && let Some(results) = working.matrix.get(&group.id)
            {
                record_connection(
                    root,
                    &input.config,
                    connection,
                    results.clone(),
                    "apply",
                    crate::native::verification_context(
                        &working.native,
                        &working.native_observations,
                        &input.config,
                        &connection.id,
                    )?,
                )?;
            }
        }
        private_write(&root.join("working.json"), &working)?;
        private_write(&root.join("status.json"), &report)?;
        journal.phase = "complete".to_owned();
        private_write(&root.join("journal.json"), &journal)?;
        let cleanup = cleanup_retired(root, &client, native, &mut working);
        report["native_cleanup_required"] = json!(!working.native_retired.is_empty());
        if cleanup.is_err() {
            report["native_cleanup_reason"] = json!(
                "owned native resources retained; inspect status and apply again after reconciliation"
            );
        }
        private_write(&root.join("status.json"), &report)?;
        diagnostics::save_handlers(root, &working.plan_id, probe_handlers);
        Ok(report)
    })();
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            if journal.submitted.is_empty()
                && promoting.is_empty()
                && !journal.plan.native_intents.is_empty()
            {
                recovery_required(root, &mut journal)?;
                return Err(io::Error::other(format!(
                    "native preparation failed: {error}; inspect routing status and recover the recorded plan"
                )));
            }
            if journal.submitted.is_empty() {
                journal.phase = "rejected".to_owned();
                private_write(&root.join("journal.json"), &journal)?;
                private_write(
                    &root.join("status.json"),
                    &json!({"state":"rejected","plan_id":journal.plan.id,"mismatch":true}),
                )?;
                return Err(error);
            }
            if client.cancelled() {
                recovery_required(root, &mut journal)?;
                return Err(io::Error::other(
                    "apply interrupted; inspect routing status and recover the recorded plan",
                ));
            }
            match recover(root, &client, &mut journal, native) {
                Ok(report) => Err(io::Error::other(format!(
                    "apply failed: {error}; recovery state: {}",
                    report["state"].as_str().unwrap_or("unknown")
                ))),
                Err(_) => Err(io::Error::other(
                    "apply failed; recovery requires inspection; saved and running state may differ; no further writes attempted",
                )),
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    plan: Plan,
    submitted: Vec<Snapshot>,
    previous: Option<Working>,
    phase: String,
}
fn pending(j: &Journal) -> bool {
    !matches!(j.phase.as_str(), "complete" | "restored" | "rejected")
}
fn submit(
    root: &Path,
    client: &Client,
    journal: &mut Journal,
    snapshot: &Snapshot,
) -> io::Result<()> {
    let expected = journal.submitted.last().unwrap_or(&journal.plan.base);
    if &client.read()? != expected {
        return Err(invalid("observed panel drift before write"));
    }
    journal.submitted.push(snapshot.clone());
    private_write(&root.join("journal.json"), journal)?;
    client.update(snapshot)?;
    if client.read()? != *snapshot {
        return Err(io::Error::other(
            "saved panel settings do not match submitted candidate",
        ));
    }
    Ok(())
}
fn verify(
    client: &Client,
    snapshot: &Snapshot,
    config: &Config,
    proxy: &Proxy,
    matrix: &Matrix,
    ingress: &[String],
    health: Option<&BTreeMap<String, crate::health::Observation>>,
) -> io::Result<()> {
    if client.read()? != *snapshot {
        return Err(invalid("observed panel drift during verification"));
    }
    wait_routes(client, config, matrix, ingress)?;
    let mut verified = matrix.clone();
    for group in config.groups.iter().filter(|g| g.healthcheck.is_some()) {
        if let Some(record) = health.and_then(|h| group.primary.as_ref().and_then(|id| h.get(id)))
            && record.fresh
            && record.available
            && record.failures > 0
            && let Some(combinations) = verified.get_mut(&group.id)
        {
            for (capability, reason) in combinations {
                if record
                    .results
                    .get(capability)
                    .is_none_or(|r| r != "verified")
                {
                    *reason = "not_rechecked".into();
                }
            }
        }
    }
    crate::probe::check(client, config, proxy, Some(&verified))?;
    if client.read()? != *snapshot {
        return Err(invalid("observed panel drift after traffic verification"));
    }
    Ok(())
}
fn verify_routes(
    client: &Client,
    config: &Config,
    matrix: &Matrix,
    ingress: &[String],
) -> io::Result<()> {
    let mut tags = ingress.to_vec();
    tags.push(PROBE_TAG.to_owned());
    for rule in &config.rules {
        let Ok(network) = Network::parse(&rule.destination) else {
            continue;
        };
        let bits = if network.address.is_ipv4() { 32 } else { 128 };
        let number = match network.address {
            std::net::IpAddr::V4(a) => u32::from(a) as u128,
            std::net::IpAddr::V6(a) => u128::from(a),
        };
        let mask = if network.prefix == 0 {
            if bits == 32 {
                u32::MAX as u128
            } else {
                u128::MAX
            }
        } else {
            (1_u128 << (bits - network.prefix)) - 1
        };
        let last = if bits == 32 {
            std::net::IpAddr::V4(((number | mask) as u32).into())
        } else {
            std::net::IpAddr::V6((number | mask).into())
        };
        for address in [network.address, last] {
            let group =
                winner(config, address).ok_or_else(|| invalid("invalid desired rule coverage"))?;
            for protocol in ["tcp", "udp"] {
                let capability = format!("{protocol}_ipv{}", if address.is_ipv4() { 4 } else { 6 });
                let primary = config
                    .groups
                    .iter()
                    .find(|g| g.id == group)
                    .and_then(|g| g.primary.as_ref());
                let expected = if allowed(matrix, group, &capability) {
                    format!(
                        "wgates-out-{}",
                        primary.ok_or_else(|| invalid("missing primary"))?
                    )
                } else {
                    "wgates-block".to_owned()
                };
                for tag in &tags {
                    if client.route(tag, &address.to_string(), protocol, 443)? != expected {
                        return Err(io::Error::other(
                            "running rule selects an unexpected outbound",
                        ));
                    }
                }
            }
        }
    }
    if config.scope.is_some() {
        return verify_scoped_routes(client, config, matrix, ingress);
    }
    crate::domain::verify_routes(client, config, matrix, ingress)?;
    for address in ["198.51.100.254", "2001:db8:ffff::1"] {
        if winner(config, address.parse().unwrap()).is_none() {
            for tag in &tags {
                for protocol in ["tcp", "udp"] {
                    if client.route(tag, address, protocol, 443)? != "wgates-direct" {
                        return Err(io::Error::other("unmatched runtime route is not direct"));
                    }
                }
            }
        }
    }
    Ok(())
}
fn wait_routes(
    client: &Client,
    config: &Config,
    matrix: &Matrix,
    ingress: &[String],
) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        client.check()?;
        let result = (|| {
            if client.status()?["running"] != true {
                return Err(io::Error::other("Xray is not running after apply"));
            }
            verify_routes(client, config, matrix, ingress)
        })();
        match result {
            Ok(()) => return Ok(()),
            Err(error) if std::time::Instant::now() >= deadline => return Err(error),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

fn observation(id: &str, config: &Config, snapshot: &Snapshot, matrix: &Matrix) -> Value {
    let verified = matrix
        .values()
        .flat_map(|v| v.values())
        .filter(|v| v.as_str() == "verified")
        .count();
    let total: usize = matrix.values().map(BTreeMap::len).sum();
    json!({"state":if total>0&&verified==0{"blocked"}else if verified<total{"partial"}else{"applied"},"plan_id":id,
        "desired_revision":config.revision,"running_revision":config.revision,"saved_digest":digest(snapshot).ok(),"capabilities":matrix,
        "mismatch":false,"runtime_verification":if verified>0{"traffic_and_routes"}else{"blocked_routes_only"},
        "observed_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()})
}
fn recovery_required(root: &Path, journal: &mut Journal) -> io::Result<()> {
    journal.phase = "recovery_required".to_owned();
    private_write(&root.join("journal.json"), journal)?;
    private_write(
        &root.join("status.json"),
        &json!({"state":"recovery_required","plan_id":journal.plan.id,
        "desired_revision":journal.plan.input.config.revision,"running_revision":null,"mismatch":true,"saved":"unknown","running":"unknown","native_preparation":journal.plan.native_intents}),
    )
}
fn cleanup_retired(
    root: &Path,
    client: &Client,
    native: &crate::native::Client,
    working: &mut Working,
) -> io::Result<()> {
    let generations: Vec<_> = working.native_retired.keys().cloned().collect();
    for generation in generations {
        if client.read()? != working.snapshot {
            return Err(invalid("observed panel drift; native cleanup stopped"));
        }
        crate::native::release(native, &working.native_retired[&generation])?;
        working.native_retired.remove(&generation);
        private_write(&root.join("working.json"), working)?;
    }
    Ok(())
}

fn recover(
    root: &Path,
    client: &Client,
    journal: &mut Journal,
    native: &crate::native::Client,
) -> io::Result<Value> {
    recovery_required(root, journal)?;
    let actual = client.read()?;
    if actual != journal.plan.base {
        if !journal.submitted.contains(&actual) {
            return Err(invalid(
                "intervening panel edits prevent restoration; retain state and reconcile manually",
            ));
        }
        if client.read()? != actual {
            return Err(invalid(
                "panel changed before restoration; no overwrite attempted",
            ));
        }
        journal.phase = "restoring".to_owned();
        private_write(&root.join("journal.json"), journal)?;
        let update = client.update(&journal.plan.base);
        let restored = client.read()?;
        if restored != journal.plan.base {
            return Err(update
                .err()
                .unwrap_or_else(|| io::Error::other("saved restoration could not be confirmed")));
        }
    }
    if journal.plan.native_intents.values().any(|generation| {
        !journal
            .previous
            .as_ref()
            .is_some_and(|w| w.native.values().any(|p| &p.generation == generation))
    }) {
        let inventory = native.call(json!({"command":"list"}))?;
        let inventory = inventory
            .as_array()
            .ok_or_else(|| invalid("invalid native inventory"))?;
        for (id, generation) in &journal.plan.native_intents {
            if journal
                .previous
                .as_ref()
                .is_some_and(|w| w.native.values().any(|p| &p.generation == generation))
            {
                continue;
            }
            if let Some(value) = inventory
                .iter()
                .find(|v| v["prepared"]["generation"] == *generation)
            {
                let prepared: crate::native::Prepared =
                    serde_json::from_value(value["prepared"].clone())
                        .map_err(|_| invalid("invalid native preparation"))?;
                let connection = journal
                    .plan
                    .input
                    .config
                    .connections
                    .iter()
                    .find(|c| &c.id == id)
                    .ok_or_else(|| invalid("native recovery connection missing"))?;
                if &prepared.id != id
                    || prepared.profile_digest != digest(&journal.plan.input.profiles[id])?
                    || prepared.names_digest
                        != crate::native::names_digest(&journal.plan.input.config, connection)?
                {
                    return Err(invalid(
                        "native recovery resource does not match the recorded profile",
                    ));
                }
                if client.read()? != journal.plan.base {
                    return Err(invalid(
                        "panel changed before native cleanup; no resource release attempted",
                    ));
                }
                crate::native::release(native, &prepared)?;
            }
        }
    }
    let runtime_error = if let Some(previous) = &journal.previous {
        (|| -> io::Result<()> {
            let observations = crate::native::observe(native, &previous.native)?;
            if observations.iter().any(|(id, state)| {
                previous
                    .native_observations
                    .get(id)
                    .is_none_or(|old| old.session != state.session || old.dns != state.dns)
            }) {
                return Err(invalid(
                    "Previous native session changed. Preview and apply again to verify resources.",
                ));
            }
            let effective = previous.effective_config();
            crate::native::admit(
                native,
                &previous.native,
                &observations,
                &effective,
                &previous.matrix,
                || check_native_xray(native, &client.wait_running()?, json!([])),
            )?;
            verify(
                client,
                &journal.plan.base,
                &effective,
                &previous.proxy,
                &previous.matrix,
                &journal.plan.ingress,
                None,
            )?;
            if observations.iter().any(|(id, state)| {
                crate::native::should_admit(id, state, &effective, &previous.matrix)
            }) {
                check_native_xray(native, &client.wait_running()?, json!([]))?;
            }
            Ok(())
        })()
        .err()
        .map(|error| error.to_string())
    } else {
        Some("no previously verified snapshot".into())
    };
    let runtime_verified = runtime_error.is_none();
    if let Some(previous) = &journal.previous {
        let mut previous = previous.clone();
        if !previous.health.is_empty() {
            previous.health_error = Some(
                "recovery restored previous policy; preview and apply before resuming healthchecks"
                    .into(),
            );
            for record in previous.health.values_mut() {
                record.fresh = false;
                record.successes = 0;
                record.failures = 0;
            }
        }
        private_write(&root.join("working.json"), &previous)?;
    } else if let Some(current) = optional::<Working>(&root.join("working.json"))? {
        if current.plan_id != journal.plan.id {
            return Err(invalid(
                "working snapshot changed; retain it for manual recovery",
            ));
        }
        std::fs::remove_file(root.join("working.json"))?;
        std::fs::File::open(root)?.sync_all()?;
    }
    journal.phase = "restored".to_owned();
    private_write(&root.join("journal.json"), journal)?;
    let report = json!({"state":if runtime_verified{"restored"}else{"restored_runtime_unverified"},"plan_id":journal.plan.id,
        "desired_revision":journal.plan.input.config.revision,"running_revision":if runtime_verified{journal.previous.as_ref().map(|w|w.config.revision)}else{None},
        "runtime_verification_error":runtime_error,"saved":"restored","running":if runtime_verified{"verified_previous"}else{"unverified"},"mismatch":true});
    private_write(&root.join("status.json"), &report)?;
    Ok(report)
}

impl Service {
    pub fn describe_group_observations(
        &self,
        response: &mut Value,
        observed_digest: &Value,
    ) -> io::Result<()> {
        let expected = store::text(observed_digest)?;
        let changed = || invalid("routing observation changed during listing; retry");
        if self.busy()
            || optional::<Journal>(&self.root.join("journal.json"))?
                .as_ref()
                .is_some_and(pending)
        {
            return Err(changed());
        }
        let working: Working = optional(&self.root.join("working.json"))?.ok_or_else(changed)?;
        if working.observation_token()? != expected {
            return Err(changed());
        }
        let config = working.effective_config();
        for row in response["data"].as_array_mut().into_iter().flatten() {
            let selected = config
                .groups
                .iter()
                .find(|group| row["id"] == group.id)
                .filter(|group| {
                    crate::capability::ALL
                        .iter()
                        .any(|c| allowed(&working.matrix, &group.id, c))
                })
                .and_then(|group| crate::domain::connection(&config, group));
            row["last_observed_selection"] = selected.map_or(Value::Null, |connection| {
                json!({"id":connection.id,"name":connection.name,"protocol":connection.protocol})
            });
        }
        Ok(())
    }

    pub fn describe_connections(
        &self,
        response: &mut Value,
        config: &Config,
        observed_digest: Option<&Value>,
    ) -> io::Result<()> {
        let busy = self.busy();
        let inspected = (|| -> io::Result<(bool, Option<Working>)> {
            let pending = optional::<Journal>(&self.root.join("journal.json"))?
                .as_ref()
                .is_some_and(pending);
            Ok((pending, optional(&self.root.join("working.json"))?))
        })();
        if let Some(requested) = observed_digest {
            let expected = store::text(requested)?;
            let matches = matches!(&inspected, Ok((false, Some(working)))
                if working.observation_token().is_ok_and(|current| current == expected));
            if busy || !matches {
                return Err(invalid("routing observation changed during listing; retry"));
            }
        }
        let native_live = inspected
            .as_ref()
            .ok()
            .and_then(|(_, w)| w.as_ref())
            .map(|w| crate::native::observe(&self.native, &w.native));
        let records: io::Result<Option<ConnectionObservations>> =
            optional(&self.root.join("connections.json"));
        let by_id: HashMap<_, _> = config
            .connections
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        let describe = |value: &mut Value| {
            let connection = value["id"].as_str().and_then(|id| by_id.get(id).copied());
            let fields = match &inspected {
                Err(_) => {
                    json!({"runtime":"unknown","runtime_reason":"routing_state_unreadable","capabilities":[]})
                }
                Ok((true, _)) => {
                    json!({"runtime":"unknown","runtime_reason":"apply_or_recovery_pending","capabilities":[]})
                }
                Ok((false, None)) => {
                    json!({"runtime":"unavailable","runtime_reason":"not_applied","capabilities":[]})
                }
                Ok((false, Some(w))) if w.config.revision != config.revision => {
                    json!({"runtime":"pending_apply","runtime_reason":"desired_state_changed","capabilities":[],"running_revision":w.config.revision})
                }
                Ok((false, Some(w))) => {
                    let selected = connection.filter(|c| {
                        w.config
                            .connections
                            .iter()
                            .any(|old| old.id == c.id && old.profile_ref == c.profile_ref)
                            && w.config.groups.iter().any(|g| {
                                g.id == c.group_id
                                    && w.selected
                                        .get(&g.id)
                                        .map(|v| v.as_deref())
                                        .unwrap_or(g.primary.as_deref())
                                        == Some(&c.id)
                            })
                    });
                    let capabilities: Vec<_> = selected
                        .and_then(|c| w.matrix.get(&c.group_id))
                        .map(|m| {
                            m.iter()
                                .filter(|(_, v)| v.as_str() == "verified")
                                .map(|(k, _)| k.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({"runtime":if capabilities.is_empty(){"unavailable"}else{"applied"},"runtime_reason":if selected.is_some(){"last_apply_observation"}else{"not_selected"},"capabilities":capabilities,"running_revision":w.config.revision})
                }
            };
            if let Some(object) = value.as_object_mut() {
                object.extend(fields.as_object().unwrap().clone());
                if let Ok((_, Some(working))) = &inspected
                    && let Some(id) = object.get("id").and_then(Value::as_str)
                    && let Some(record) = working.health.get(id)
                {
                    object.insert("health".into(), record.describe());
                }
                if let Some(connection) = connection {
                    match &records {
                        Ok(records) => {
                            let record = records.as_ref().and_then(|r| r.get(&connection.id));
                            object.insert(
                                "verification".into(),
                                connection_verification(
                                    config,
                                    connection,
                                    record,
                                    inspected
                                        .as_ref()
                                        .ok()
                                        .and_then(|(_, w)| w.as_ref())
                                        .and_then(|w| {
                                            native_live
                                                .as_ref()
                                                .and_then(|r| r.as_ref().ok())
                                                .and_then(|live| {
                                                    crate::native::verification_context(
                                                        &w.native,
                                                        live,
                                                        config,
                                                        &connection.id,
                                                    )
                                                    .ok()
                                                    .flatten()
                                                })
                                        })
                                        .as_deref(),
                                ),
                            );
                            if let Some(record) = record {
                                let authentication = if connection_binding(config, connection)
                                    .is_ok_and(|b| b == record.binding)
                                {
                                    if record.results.values().any(|v| v == "verified") {
                                        "traffic_verified"
                                    } else if record
                                        .results
                                        .values()
                                        .any(|v| v.starts_with("probe_failed:"))
                                    {
                                        "unknown"
                                    } else {
                                        "not_attempted"
                                    }
                                } else {
                                    "unknown"
                                };
                                object.insert("authentication".into(), json!(authentication));
                            }
                        }
                        Err(_) => {
                            object.insert(
                                "verification".into(),
                                json!({"state":"unknown","reason":"observation_state_unreadable"}),
                            );
                            object.insert("authentication".into(), json!("unknown"));
                        }
                    }
                }
            }
            if let Some(object) = value.as_object_mut()
                && object
                    .get("protocol")
                    .and_then(Value::as_str)
                    .is_some_and(crate::native::is_native)
            {
                let id = object
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                match &native_live {
                    Some(Ok(observations)) => {
                        if let Some(observation) = observations.get(&id) {
                            object
                                .insert("authentication".into(), json!(observation.authentication));
                            object.insert("native_runtime".into(), observation.report());
                            let current = inspected
                                .as_ref()
                                .ok()
                                .and_then(|(_, w)| w.as_ref())
                                .and_then(|w| w.native_observations.get(&id))
                                .is_some_and(|old| {
                                    old.session == observation.session && old.dns == observation.dns
                                });
                            if !observation.admitted
                                || observation.reason == crate::native::NETBIRD_CONFIRMING_ROUTES
                                || !current
                                || !crate::native::probe_ready(&observation.authentication)
                            {
                                object.insert("capabilities".into(), json!([]));
                                object.insert("runtime".into(), json!("unavailable"));
                                object.insert(
                                    "runtime_reason".into(),
                                    json!("native_session_requires_verification"),
                                );
                            }
                            object.insert(
                                "effective_dns".into(),
                                json!(
                                    connection
                                        .and_then(|c| c.dns.clone())
                                        .or_else(|| observation.dns.clone())
                                ),
                            );
                        }
                    }
                    Some(Err(_)) => {
                        object.insert("authentication".into(), json!("unknown"));
                        object.insert(
                            "native_runtime".into(),
                            json!({"reason":"native_runtime_unavailable"}),
                        );
                        object.insert("capabilities".into(), json!([]));
                    }
                    None => {}
                }
            }
        };
        if let Some(items) = response["data"].as_array_mut() {
            for value in items {
                describe(value);
            }
        } else {
            describe(&mut response["data"]);
        }
        Ok(())
    }
}

fn effective_config(config: &Config, selected: &BTreeMap<String, Option<String>>) -> Config {
    let mut config = config.clone();
    for group in &mut config.groups {
        if let Some(connection) = selected.get(&group.id) {
            group.primary = connection.clone();
        }
    }
    config
}
fn select(
    config: &Config,
    health: &BTreeMap<String, crate::health::Observation>,
) -> BTreeMap<String, Option<String>> {
    config
        .groups
        .iter()
        .filter(|g| g.healthcheck.is_some())
        .map(|g| {
            let selected = g
                .primary
                .iter()
                .chain(g.fallbacks.iter())
                .find(|id| health.get(*id).is_some_and(|r| r.available && r.fresh))
                .cloned();
            (g.id.clone(), selected)
        })
        .collect()
}
fn select_matrix(
    config: &Config,
    selected: &BTreeMap<String, Option<String>>,
    health: &BTreeMap<String, crate::health::Observation>,
    matrix: &mut Matrix,
) {
    for group in config.groups.iter().filter(|g| g.healthcheck.is_some()) {
        let result = selected
            .get(&group.id)
            .and_then(|v| v.as_ref())
            .and_then(|id| health.get(id))
            .map(|r| r.admitted.clone())
            .unwrap_or_else(|| {
                CAPABILITIES
                    .into_iter()
                    .chain(["dns"])
                    .map(|c| (c.into(), "no_eligible_connection".into()))
                    .collect()
            });
        let mut result = result;
        if !crate::domain::rules(config)
            .iter()
            .any(|(_, r)| r.group_id == group.id)
        {
            result.remove("dns");
        }
        matrix.insert(group.id.clone(), result);
    }
}
impl Working {
    fn observation_token(&self) -> io::Result<String> {
        digest(&(
            &self.plan_id,
            self.config.revision,
            &self.snapshot,
            &self.selected,
            &self.matrix,
        ))
    }

    fn effective_config(&self) -> Config {
        effective_config(
            &crate::native::effective(&self.config, &self.native_observations),
            &self.selected,
        )
    }
    fn health_report(
        &self,
        native: &BTreeMap<String, crate::native::Observation>,
        retry_in_seconds: Option<u64>,
    ) -> Value {
        json!({"plan_id":self.plan_id,"running_revision":self.config.revision,"error":self.health_error.as_deref().map(diagnostics::health_problem),
            "panel_retry_in_seconds":retry_in_seconds,
            "groups":self.config.groups.iter().filter(|g|g.healthcheck.is_some()).map(|g|{
                let selected=self.selected.get(&g.id).and_then(|v|v.as_ref());
                json!({"group_id":g.id,"selected_connection":selected,"reason":if selected==g.primary.as_ref(){"primary"}else if selected.is_some(){"fallback"}else{"no_eligible_connection"},"required_capabilities":g.healthcheck.as_ref().unwrap().required_capabilities,
                "connections":self.config.connections.iter().filter(|c|c.group_id==g.id).map(|c|(c.id.clone(),{
                    let mut status = self.health.get(&c.id).map(|r|r.describe()).unwrap_or(json!({"state":"unknown"}));
                    if let Some(recovery) = native.get(&c.id).and_then(|o|o.forti_recovery.as_ref()) {
                        status["forti_recovery"] = json!(recovery);
                    }
                    status
                })).collect::<BTreeMap<_,_>>()})
            }).collect::<Vec<_>>()})
    }
}
impl Service {
    pub fn tick(&mut self) {
        if self.busy() || self.stopping.load(Ordering::Relaxed) {
            return;
        }
        let retry = *self.panel_backoff.lock().unwrap();
        let now = std::time::Instant::now();
        if !self.reload_health
            && retry.is_none_or(|retry| retry.due > now)
            && self
                .health_due
                .values()
                .all(|due| *due > std::time::Instant::now())
        {
            return;
        }
        self.reload_health = false;
        let ready = (|| -> io::Result<Option<(Working, Vec<String>)>> {
            let journal = optional::<Journal>(&self.root.join("journal.json"))?;
            if journal.as_ref().is_some_and(pending) {
                self.health_due.clear();
                *self.panel_backoff.lock().unwrap() = None;
                return Ok(None);
            }
            let Some(working) = optional::<Working>(&self.root.join("working.json"))? else {
                return Ok(None);
            };
            let retrying = matches!(
                working.health_error.as_deref(),
                Some(crate::panel::READ_UNAVAILABLE | crate::panel::LEGACY_READ_ERROR)
            );
            if working.profiles.is_empty() || (working.health_error.is_some() && !retrying) {
                self.health_due.clear();
                *self.panel_backoff.lock().unwrap() = None;
                return Ok(None);
            }
            if retrying && retry.is_some_and(|retry| retry.due > now) {
                self.health_due.clear();
                return Ok(None);
            }
            if !retrying {
                *self.panel_backoff.lock().unwrap() = None;
            }
            if self.active_plan.as_ref() != Some(&working.plan_id) {
                self.active_plan = Some(working.plan_id.clone());
                self.health_due.clear();
                for group in &working.config.groups {
                    if let Some(check) = &group.healthcheck {
                        self.health_due.insert(
                            group.id.clone(),
                            now + std::time::Duration::from_secs(check.interval_seconds),
                        );
                    }
                }
            }
            let restored = journal.as_ref().is_some_and(|j| j.phase == "restored");
            let mut due = Vec::new();
            for group in &working.config.groups {
                if let Some(check) = &group.healthcheck {
                    let next = self.health_due.entry(group.id.clone()).or_insert(now);
                    let selection_needs_check = restored
                        && working
                            .selected
                            .get(&group.id)
                            .and_then(Option::as_ref)
                            .and_then(|id| working.health.get(id))
                            .is_some_and(|record| !record.fresh);
                    if retrying || *next <= now || selection_needs_check {
                        due.push(group.id.clone());
                        *next = now + std::time::Duration::from_secs(check.interval_seconds);
                    }
                }
            }
            Ok(if due.is_empty() {
                None
            } else {
                Some((working, due))
            })
        })();
        let (working, due) = match ready {
            Ok(Some(v)) => v,
            _ => return,
        };
        let root = self.root.clone();
        let busy = self.busy.clone();
        let stopping = self.stopping.clone();
        let native = self.native.clone();
        let events = self.events.clone();
        let panel_backoff = self.panel_backoff.clone();
        busy.store(true, Ordering::Relaxed);
        match thread::Builder::new()
            .name("healthcheck".into())
            .spawn(move || {
                let result = health_cycle(&root, working, due, stopping.clone(), &native);
                if let Err(error) = result {
                    let mut backoff = panel_backoff.lock().unwrap();
                    *backoff = if crate::panel::read_unavailable(&error) {
                        let step = backoff.map_or(0, |previous| (previous.step + 1).min(3));
                        Some(PanelBackoff {
                            due: std::time::Instant::now()
                                + std::time::Duration::from_secs([5, 15, 30, 60][step]),
                            step,
                        })
                    } else {
                        None
                    };
                    drop(backoff);
                    let reason = diagnostics::health_problem(&error.to_string());
                    events.record("healthcheck", reason);
                    eprintln!("wgates: healthcheck suspended ({reason})");
                    if !stopping.load(Ordering::Relaxed)
                        && let Ok(Some(mut working)) =
                            optional::<Working>(&root.join("working.json"))
                    {
                        working.health_error = Some(error.to_string());
                        let _ = private_write(&root.join("working.json"), &working);
                    }
                } else {
                    *panel_backoff.lock().unwrap() = None;
                    events.record("healthcheck", "completed");
                }
                busy.store(false, Ordering::Relaxed);
            }) {
            Ok(worker) => self.worker = Some(worker),
            Err(_) => self.busy.store(false, Ordering::Relaxed),
        }
    }
}
fn health_cycle(
    root: &Path,
    mut working: Working,
    due: Vec<String>,
    stopping: Arc<AtomicBool>,
    native: &crate::native::Client,
) -> io::Result<()> {
    let settings: Settings = read(&root.join("panel.json"))?;
    if working.panel_digest.as_ref() != Some(&digest(&settings)?) {
        return Err(invalid(
            "panel identity changed; preview and apply before healthchecks",
        ));
    }
    let client = Client::new(settings, stopping)?;
    client.running()?;
    if client.read()? != working.snapshot {
        return Err(invalid("observed panel drift; automatic writes stopped"));
    }
    if working.health_error.is_some() {
        if let Err(error) = verify_routes(
            &client,
            &working.effective_config(),
            &working.matrix,
            &ingress(&working.snapshot, &working.config)?,
        ) {
            return if crate::panel::read_unavailable(&error) {
                Err(error)
            } else {
                Err(invalid(
                    "running panel verification failed during healthcheck recovery",
                ))
            };
        }
        working.health_error = None;
    }
    let mut observations = crate::native::health_observations(native, &working.native)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for connection in working
        .config
        .connections
        .iter()
        .filter(|c| c.protocol == "forti" && due.contains(&c.group_id))
    {
        let Some((generation, state)) = working
            .native
            .get(&connection.id)
            .zip(observations.get_mut(&connection.id))
        else {
            continue;
        };
        if state.remembered
            && matches!(
                state.reason.as_str(),
                "native_tunnel_down" | "forti_transport_unavailable"
            )
            && state.forti_recovery.as_ref().map_or(
                state.reason == "native_tunnel_down",
                |recovery| {
                    recovery.next_retry_at.is_some_and(|due| due <= now)
                        && recovery.state == crate::native::FortiRecoveryState::Waiting
                },
            ) && let Ok(response) = native.call(json!({
            "command":"recover-forti", "generation":generation.generation, "session":state.session,
        })) && let Ok(observation) = serde_json::from_value(response)
        {
            *state = observation;
        }
    }
    let verification_changed = |id: &str, state: &crate::native::Observation| {
        working.native_observations.get(id).is_none_or(|old| {
            old.session != state.session
                || old.dns != state.dns
                || (crate::native::probe_ready(&old.authentication)
                    && !crate::native::probe_ready(&state.authentication)
                    && working.config.connections.iter().any(|connection| {
                        connection.id == id
                            && matches!(connection.protocol.as_str(), "forti" | "netbird")
                    }))
        })
    };
    let native_changed = observations
        .iter()
        .any(|(id, state)| verification_changed(id, state));
    let mut matrix = working.matrix.clone();
    for (id, state) in &observations {
        let changed = verification_changed(id, state);
        if (changed || !crate::native::probe_ready(&state.authentication))
            && let Some(connection) = working.config.connections.iter().find(|c| c.id == *id)
            && let Some(group) = working.config.groups.iter().find(|g| {
                g.id == connection.group_id
                    && g.healthcheck.is_none()
                    && g.primary.as_ref() == Some(id)
            })
            && matrix.contains_key(&group.id)
        {
            let mut blocked =
                crate::native::blocked(connection, "native_session_requires_verification", false);
            if !crate::domain::rules(&working.config)
                .iter()
                .any(|(_, rule)| rule.group_id == group.id)
            {
                blocked.remove("dns");
            }
            matrix.insert(group.id.clone(), blocked);
        }
        if changed
            && working.native_observations.contains_key(id)
            && let Some(record) = working.health.get_mut(id)
        {
            record.available = false;
            record.fresh = false;
            record.successes = 0;
            record.failures = 0;
            record.was_down = true;
            record.admitted.clear();
        }
    }
    working.native_observations = observations;
    let config = crate::native::effective(&working.config, &working.native_observations);
    for connection in &config.connections {
        if !due.contains(&connection.group_id) {
            continue;
        }
        let group = working
            .config
            .groups
            .iter()
            .find(|g| g.id == connection.group_id)
            .unwrap();
        let check = group.healthcheck.as_ref().unwrap();
        let results = if let Some(reason) =
            crate::native::readiness(connection, &working.native_observations)
        {
            crate::native::blocked(connection, reason, true)
        } else {
            crate::probe::health(&client, &config, connection, &working.proxy)?
        };
        working
            .health
            .get_mut(&connection.id)
            .ok_or_else(|| invalid("health state missing; preview and apply again"))?
            .record(results, check);
    }
    if client.read()? != working.snapshot {
        return Err(invalid(
            "observed panel drift during healthcheck; automatic writes stopped",
        ));
    }
    for (id, state) in &working.native_observations {
        if let Some(recovery) = &state.forti_recovery
            && recovery.state == crate::native::FortiRecoveryState::Verifying
            && let Some(connection) = working.config.connections.iter().find(|c| &c.id == id)
            && due.contains(&connection.group_id)
            && let Some(check) = working
                .config
                .groups
                .iter()
                .find(|g| g.id == connection.group_id)
                .and_then(|g| g.healthcheck.as_ref())
            && working.health.get(id).is_some_and(|health| {
                health.fresh && health.available && health.successes >= check.recovery_threshold
            })
        {
            let _ = native.call(json!({
                "command":"confirm-forti-recovery", "generation":working.native[id].generation, "session":state.session,
            }));
        }
    }
    let selected = select(&working.config, &working.health);
    select_matrix(&working.config, &selected, &working.health, &mut matrix);
    if selected == working.selected && matrix == working.matrix && !native_changed {
        private_write(&root.join("working.json"), &working)?;
        let status_path = root.join("status.json");
        if optional::<Value>(&status_path)?.is_some_and(|status| {
            matches!(
                status["state"].as_str(),
                Some("restored" | "restored_runtime_unverified")
            )
        }) {
            let effective = effective_config(&config, &selected);
            if verify(
                &client,
                &working.snapshot,
                &effective,
                &working.proxy,
                &matrix,
                &ingress(&working.snapshot, &working.config)?,
                None,
            )
            .is_ok()
            {
                private_write(
                    &status_path,
                    &observation(&working.plan_id, &effective, &working.snapshot, &matrix),
                )?;
            }
        }
        return Ok(());
    }
    let effective = effective_config(&config, &selected);
    let input = Input {
        config: effective.clone(),
        profiles: working.profiles.clone(),
        native: working.native.clone(),
    };
    let ingress = ingress(&working.snapshot, &working.config)?;
    let candidate = render(&input, &working.snapshot, &working.proxy, &ingress, &matrix)?;
    let previous: Working = read(&root.join("working.json"))?;
    let plan = Plan {
        id: random_id()?,
        desired_digest: crate::native::desired_digest(&input)?,
        panel_digest: working.panel_digest.clone().unwrap(),
        input,
        base: working.snapshot.clone(),
        candidate: candidate.clone(),
        proxy: working.proxy.clone(),
        ingress: ingress.clone(),
        native_intents: working
            .native
            .iter()
            .map(|(id, p)| (id.clone(), p.generation.clone()))
            .collect(),
    };
    let mut journal = Journal {
        plan,
        submitted: Vec::new(),
        previous: Some(previous),
        phase: "applying".into(),
    };
    private_write(&root.join("journal.json"), &journal)?;
    let mut netbird_changed_during_switch = false;
    let result = (|| -> io::Result<()> {
        submit(root, &client, &mut journal, &candidate)?;
        let verification = crate::native::admit(
            native,
            &working.native,
            &working.native_observations,
            &effective,
            &matrix,
            || check_native_xray(native, &client.wait_running()?, json!([])),
        )
        .and_then(|()| {
            verify(
                &client,
                &candidate,
                &effective,
                &working.proxy,
                &matrix,
                &ingress,
                Some(&working.health),
            )
        });
        // NetBird may close the bridge while admission or traffic checks run.
        if verification.is_err()
            && working
                .native_observations
                .values()
                .any(|state| state.netbird_routes_revision.is_some())
        {
            netbird_changed_during_switch =
                crate::native::health_observations(native, &working.native).is_ok_and(|latest| {
                    effective
                        .groups
                        .iter()
                        .filter(|group| {
                            matrix
                                .get(&group.id)
                                .is_some_and(|m| m.values().any(|state| state == "verified"))
                        })
                        .filter_map(|group| group.primary.as_ref())
                        .any(|id| {
                            working
                                .native_observations
                                .get(id)
                                .zip(latest.get(id))
                                .is_some_and(|(before, after)| {
                                    before.netbird_runtime_changed(after)
                                })
                        })
                });
        }
        verification?;
        working.snapshot = candidate;
        working.selected = selected;
        working.matrix = matrix;
        private_write(&root.join("working.json"), &working)?;
        private_write(
            &root.join("status.json"),
            &observation(
                &working.plan_id,
                &effective,
                &working.snapshot,
                &working.matrix,
            ),
        )?;
        journal.phase = "complete".into();
        private_write(&root.join("journal.json"), &journal)
    })();
    if let Err(error) = result {
        if journal.submitted.is_empty() && crate::panel::read_unavailable(&error) {
            journal.phase = "rejected".into();
            private_write(&root.join("journal.json"), &journal)?;
            return Err(error);
        }
        if client.cancelled() {
            recovery_required(root, &mut journal)?;
        } else {
            let restored = recover(root, &client, &mut journal, native);
            if (crate::native::unavailable(&error) || netbird_changed_during_switch)
                && restored.as_ref().is_ok_and(|report| {
                    matches!(
                        report["state"].as_str(),
                        Some("restored" | "restored_runtime_unverified")
                    )
                })
            {
                let mut previous: Working = read(&root.join("working.json"))?;
                previous.health_error = None;
                private_write(&root.join("working.json"), &previous)?;
                return Ok(());
            }
        }
        return Err(io::Error::other(format!(
            "automatic switch failed: {error}; inspect routing status and recover the recorded plan if required"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn staged_netbird_preserves_forti_and_promotes_only_one_port() {
        let mut config: crate::store::Config = serde_json::from_value(json!({
            "schema_version":2,"revision":9,
            "connections":[
                {"id":"c3","name":"office","group_id":"g1","protocol":"forti","revision":3,"profile_ref":"fixture"},
                {"id":"c4","name":"remote","group_id":"g2","protocol":"netbird","revision":4,"profile_ref":"fixture","dns":"tcp://10.2.0.1:53"}
            ],
            "groups":[
                {"id":"g1","name":"Office","revision":5,"primary":"c3","hosts":{"app.example":"10.2.3.4"},"healthcheck":{"target":"https://app.example","required_capabilities":["tcp_ipv4"]}},
                {"id":"g2","name":"Remote","revision":6,"primary":"c4","healthcheck":{"target":"https://remote.test","required_capabilities":["tcp_ipv4"]}}
            ],
            "rules":[
                {"id":"r7","destination":"app.example","group_id":"g1","revision":7},
                {"id":"r8","destination":"remote.test","group_id":"g2","revision":8}
            ],
            "scope":{"ingress_tags":["work"],"group_ids":["g1","g2"]}
        })).unwrap();
        crate::scope::validate_routing(&config).unwrap();
        assert_eq!(
            eligibility(&config)["r8"]["dns"]["reason"],
            "healthcheck_pending"
        );
        let mut denied = config.clone();
        denied.connections[1].allowed_capabilities = vec!["tcp_ipv4".into()];
        denied.connections[1].dns = Some("udp://10.2.0.1:53".into());
        assert!(crate::scope::validate_routing(&denied).is_err());
        config.rules[0].port = std::num::NonZeroU16::new(443);
        crate::scope::validate_routing(&config).unwrap();
        let mut fixture = json!(config);
        fixture["scope"]["staged_group_ids"] = json!(["g2"]);
        fixture["rules"].as_array_mut().unwrap().push(json!({"id":"r9","destination":"full:db.example","group_id":"g2","revision":9,"port":14444}));
        config = serde_json::from_value(fixture.clone()).unwrap();
        crate::scope::validate_routing(&config).unwrap();
        let mut previous = config.clone();
        previous.scope.as_mut().unwrap().staged_group_ids.clear();
        previous.rules[2].group_id = "g1".into();
        assert!(validate_staging(&previous, &config).is_err());
        previous.rules[2].id = "r10".into();
        assert!(validate_staging(&previous, &config).is_err());
        previous.rules.retain(|rule| rule.id == "r7");
        validate_staging(&previous, &config).unwrap();
        let tags = vec!["work".to_owned()];
        let mut input = Input {
            config,
            profiles: BTreeMap::new(),
            native: Default::default(),
        };
        let mut matrix = BTreeMap::from([(
            "g2".into(),
            BTreeMap::from([("tcp_ipv4".into(), "verified".into())]),
        )]);
        let staged = scoped_domains(&input, &tags, &matrix);
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0]["ruleTag"], "wgates-r7-block");
        matrix.insert("g1".into(), matrix["g2"].clone());
        let office = scoped_domains(&input, &tags, &matrix);
        assert_eq!(office[0]["outboundTag"], "wgates-out-c3");
        fixture["scope"]["staged_group_ids"] = json!([]);
        input.config = serde_json::from_value(fixture).unwrap();
        let active = scoped_domains(&input, &tags, &matrix);
        assert!(office.iter().all(|route| active.contains(route)));
        let db = active
            .iter()
            .filter(|r| r["domain"] == json!(["full:db.example"]))
            .collect::<Vec<_>>();
        assert_eq!(db.len(), 2);
        assert_eq!(db[0]["outboundTag"], "wgates-out-c4");
        assert_eq!(db[1]["outboundTag"], "wgates-block");
        assert!(db.iter().all(|r| r["port"] == "14444"));
    }

    #[test]
    fn scoped_render_preserves_panel_policy_and_blocks_unverified_names() {
        let config = serde_json::from_value(json!({
            "schema_version":2, "revision":1, "connections":[],
            "groups":[
                {"id":"g1","name":"Panel route","revision":1},
                {"id":"g2","name":"Forti route","revision":1,"primary":"c3","hosts":{"app.example":"10.2.3.4"}}
            ],
            "rules":[
                {"id":"r1","destination":"elsewhere.example","group_id":"g1","revision":1},
                {"id":"r2","destination":"app.example","group_id":"g2","revision":1}
            ],
            "scope":{"ingress_tags":["work"],"group_ids":["g2"]}
        })).unwrap();
        let base = Snapshot {
            template: json!({
                "dns":{"servers":["1.1.1.1"]},
                "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
                "routing":{"domainStrategy":"AsIs","rules":[
                    {"type":"field","inboundTag":["api"],"outboundTag":"api"},
                    {"type":"field","ip":["geoip:private"],"outboundTag":"blocked"},
                    {"type":"field","protocol":["bittorrent"],"outboundTag":"blocked"},
                    {"type":"field","domain":["domain:elsewhere.example"],"outboundTag":"direct"}
                ]}
            }),
            outbound_test_url: String::new(),
            inbounds: vec![
                json!({"tag":"work","enable":true,"protocol":"vless"}),
                json!({"tag":"personal","enable":true,"protocol":"vless"}),
            ],
        };
        let input = Input {
            config: crate::scope::effective(&config),
            profiles: BTreeMap::new(),
            native: Default::default(),
        };
        let proxy = Proxy {
            port: 1080,
            user: "probe".into(),
            password: "example".into(),
            group_users: BTreeMap::new(),
            connection_users: BTreeMap::new(),
        };
        let tags = ingress(&base, &input.config).unwrap();
        assert_eq!(tags, ["work"]);
        let unavailable = render(&input, &base, &proxy, &tags, &Matrix::new()).unwrap();
        assert_eq!(
            unavailable.template["routing"]["rules"][3]["outboundTag"],
            "wgates-block"
        );
        let matrix = BTreeMap::from([(
            "g2".into(),
            BTreeMap::from([("tcp_ipv4".into(), "verified".into())]),
        )]);
        let active = render(&input, &base, &proxy, &tags, &matrix).unwrap();
        assert_eq!(active.template["dns"], base.template["dns"]);
        let rules = active.template["routing"]["rules"].as_array().unwrap();
        let original = rules
            .iter()
            .filter(|rule| !owned(rule))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(json!(original), base.template["routing"]["rules"]);
        assert_eq!(rules[3]["inboundTag"], json!(["work"]));
        assert_eq!(rules[3]["domain"], json!(["domain:app.example"]));
        assert_eq!(rules[3]["network"], "tcp");
        assert_eq!(rules[3]["outboundTag"], "wgates-out-c3");
        assert_eq!(rules[4]["outboundTag"], "wgates-block");
        assert!(
            rules
                .iter()
                .all(|rule| rule["ruleTag"] != "wgates-unmatched")
        );
    }
}
