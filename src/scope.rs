use crate::{invalid, policy::Domain, store::Config};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;

pub const MAX_HOSTS_FILE: usize = 64 * 1024;
pub type Hosts = BTreeMap<String, Ipv4Addr>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingScope {
    pub ingress_tags: Vec<String>,
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_group_ids: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Names {
    pub hosts: Hosts,
    pub destinations: Vec<String>,
    pub resolver: Option<String>,
}

impl Names {
    #[cfg(target_os = "linux")]
    pub fn validate_source(&self, profile: &serde_json::Value) -> io::Result<()> {
        self.validate()?;
        match profile["protocol"].as_str() {
            Some("forti") if !self.hosts.is_empty() => Ok(()),
            Some("netbird") if self.hosts.is_empty() && self.resolver.is_some() => Ok(()),
            _ => Err(invalid("invalid native name source")),
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        validate_hosts(&self.hosts)?;
        if (self.hosts.is_empty() && self.resolver.is_none())
            || self.destinations.is_empty()
            || self.destinations.len() > 512
        {
            return Err(invalid(
                "native names require hosts or a resolver and 1 to 512 domain rules",
            ));
        }
        let domains = self
            .destinations
            .iter()
            .map(|name| Domain::parse(name))
            .collect::<io::Result<Vec<_>>>()?;
        if self
            .hosts
            .keys()
            .any(|name| !domains.iter().any(|domain| domain.matches(name)))
        {
            return Err(invalid(
                "each hosts name must match a domain rule in its group",
            ));
        }
        if let Some(resolver) = &self.resolver
            && !crate::policy::Resolver::parse(resolver)?.address.is_ipv4()
        {
            return Err(invalid("scoped DNS requires an IPv4 resolver"));
        }
        Ok(())
    }
}

fn host_address(address: Ipv4Addr) -> bool {
    !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_link_local()
        && address != Ipv4Addr::BROADCAST
}

fn validate_hosts(hosts: &Hosts) -> io::Result<()> {
    if hosts.len() > 512 {
        return Err(invalid("hosts may contain at most 512 names"));
    }
    for (name, address) in hosts {
        if crate::policy::domain_name(name)? != *name || !host_address(*address) {
            return Err(invalid(
                "hosts requires canonical names and usable IPv4 addresses",
            ));
        }
    }
    Ok(())
}

pub fn parse_hosts(input: &str) -> io::Result<Hosts> {
    let mut hosts = Hosts::new();
    for line in input.trim_start_matches('\u{feff}').lines() {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(address) = words.next() else {
            continue;
        };
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| invalid("hosts requires IPv4 addresses"))?;
        let aliases: Vec<_> = words.collect();
        if aliases.is_empty() {
            return Err(invalid("hosts line requires a name"));
        }
        for alias in aliases {
            let name = crate::policy::domain_name(alias)?;
            if hosts
                .insert(name, address)
                .is_some_and(|old| old != address)
            {
                return Err(invalid("hosts contains conflicting addresses for one name"));
            }
        }
    }
    validate_hosts(&hosts)?;
    Ok(hosts)
}

pub fn validate_config(config: &Config) -> io::Result<()> {
    for group in &config.groups {
        validate_hosts(&group.hosts)?;
    }
    let Some(scope) = &config.scope else {
        return Ok(());
    };
    if scope.ingress_tags.is_empty()
        || scope.group_ids.is_empty()
        || scope
            .staged_group_ids
            .iter()
            .any(|id| !scope.group_ids.contains(id))
        || scope.staged_group_ids.iter().collect::<BTreeSet<_>>().len()
            != scope.staged_group_ids.len()
        || scope.ingress_tags.len() > 32
        || scope.ingress_tags.iter().collect::<BTreeSet<_>>().len() != scope.ingress_tags.len()
        || scope.group_ids.iter().collect::<BTreeSet<_>>().len() != scope.group_ids.len()
        || scope.ingress_tags.iter().any(|tag| {
            tag.is_empty() || tag.len() > 256 || tag.trim() != tag || tag.starts_with("wgates-")
        })
        || scope
            .group_ids
            .iter()
            .any(|id| !config.groups.iter().any(|group| &group.id == id))
    {
        return Err(invalid(
            "routing scope requires unique VLESS tags and existing group IDs",
        ));
    }
    Ok(())
}

pub fn staged(config: &Config, id: &str) -> bool {
    config
        .scope
        .as_ref()
        .is_some_and(|s| s.staged_group_ids.iter().any(|g| g == id))
}

pub fn effective(config: &Config) -> Config {
    let mut config = config.clone();
    if let Some(scope) = &config.scope {
        config
            .groups
            .retain(|group| scope.group_ids.contains(&group.id));
        config
            .connections
            .retain(|connection| scope.group_ids.contains(&connection.group_id));
        config
            .rules
            .retain(|rule| scope.group_ids.contains(&rule.group_id));
    }
    config
}

pub fn names(config: &Config, connection: &crate::store::Connection) -> Option<Names> {
    config.scope.as_ref()?;
    let group = config
        .groups
        .iter()
        .find(|group| group.id == connection.group_id)?;
    Some(Names {
        hosts: group.hosts.clone(),
        destinations: crate::domain::rules(config)
            .into_iter()
            .filter(|(_, rule)| rule.group_id == group.id)
            .map(|(_, rule)| rule.destination.clone())
            .collect(),
        resolver: connection.dns.clone(),
    })
}

pub fn validate_routing(config: &Config) -> io::Result<()> {
    if config.scope.is_none() {
        if config.rules.iter().any(|r| r.port.is_some()) {
            return Err(invalid(
                "destination ports require an explicit routing scope",
            ));
        }
        if config.groups.iter().any(|group| !group.hosts.is_empty()) {
            return Err(invalid("group hosts require an explicit routing scope"));
        }
        return Ok(());
    }
    if config
        .rules
        .iter()
        .any(|rule| Domain::parse(&rule.destination).is_err())
        || config.groups.iter().any(|group| group.primary.is_none())
        || config
            .connections
            .iter()
            .any(|connection| !matches!(connection.protocol.as_str(), "forti" | "netbird"))
    {
        return Err(invalid(
            "scoped routing requires Forti or NetBird groups with a primary and domain rules",
        ));
    }
    for group in &config.groups {
        let primary = crate::domain::connection(config, group)
            .ok_or_else(|| invalid("missing scoped primary"))?;
        let forti = primary.protocol == "forti";
        if (forti && group.hosts.is_empty())
            || (!forti && !group.hosts.is_empty())
            || config
                .connections
                .iter()
                .filter(|c| c.group_id == group.id)
                .any(|c| c.protocol != primary.protocol || (!forti && c.dns.is_none()))
        {
            return Err(invalid(
                "each scoped group requires Forti with hosts or NetBird with explicit DNS and no hosts",
            ));
        }
        let check = group
            .healthcheck
            .as_ref()
            .ok_or_else(|| invalid("scoped routing requires an HTTP healthcheck"))?;
        let url = url::Url::parse(&check.target)
            .map_err(|_| invalid("invalid scoped healthcheck target"))?;
        let host = url
            .host_str()
            .ok_or_else(|| invalid("missing scoped healthcheck host"))?;
        if !matches!(url.scheme(), "http" | "https")
            || !check
                .required_capabilities
                .iter()
                .any(|capability| capability == "tcp_ipv4")
            || crate::domain::winner_at(config, host, url.port_or_known_default())
                .is_none_or(|rule| rule.group_id != group.id)
            || group
                .hosts
                .keys()
                .any(|name| !crate::domain::covers_group(config, name, &group.id))
        {
            return Err(invalid(
                "scoped healthcheck and hosts must select the group and require TCP/IPv4",
            ));
        }
    }
    for connection in &config.connections {
        names(config, connection).unwrap().validate()?;
        if connection.protocol == "netbird"
            && let Some(server) = &connection.dns
            && !crate::capability::permits_connection(
                connection,
                &crate::policy::Resolver::parse(server)?.capability(),
            )
        {
            return Err(invalid(
                "NetBird DNS transport is disabled for this connection",
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub fn configure_bridge(
    config: &mut serde_json::Value,
    names: &Names,
    effective_dns: Option<&str>,
    gate: bool,
) -> io::Result<()> {
    use serde_json::json;

    let resolver = names
        .resolver
        .as_deref()
        .or(effective_dns)
        .map(crate::policy::Resolver::parse)
        .transpose()?;
    let resolver = resolver.filter(|value| value.address.is_ipv4());
    let mut domains = names
        .hosts
        .keys()
        .map(|name| format!("full:{name}"))
        .collect::<Vec<_>>();
    let mut routes = Vec::new();
    let mut servers = Vec::new();
    if let Some(resolver) = resolver {
        let permitted = names
            .destinations
            .iter()
            .map(|name| Domain::parse(name).map(|d| d.pattern()))
            .collect::<io::Result<Vec<_>>>()?;
        domains.extend(permitted.iter().cloned());
        let address = if resolver.network == "tcp" {
            format!("tcp://{}", resolver.address)
        } else {
            resolver.address.ip().to_string()
        };
        servers.push(json!({
            "address": address, "port": resolver.address.port(), "domains": permitted,
            "tag": "forti-dns", "finalQuery": true, "skipFallback": true,
            "unexpectedIPs": ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
        }));
        routes.push(json!({
            "type":"field", "inboundTag":["forti-dns"], "ip":[resolver.address.ip().to_string()],
            "port":resolver.address.port().to_string(), "network":resolver.network, "outboundTag":"tunnel"
        }));
        routes.push(json!({"type":"field","inboundTag":["forti-dns"],"outboundTag":"block"}));
    }
    let hosts = names
        .hosts
        .iter()
        .map(|(name, address)| (format!("full:{name}"), address))
        .collect::<BTreeMap<_, _>>();
    config["dns"] =
        json!({"hosts":hosts,"servers":servers,"queryStrategy":"UseIPv4","disableFallback":true});
    config["outbounds"][0]["settings"]["domainStrategy"] = json!("ForceIPv4");
    if gate {
        routes.push(
            json!({"type":"field","inboundTag":["data"],"domain":domains,"outboundTag":"tunnel"}),
        );
    }
    routes.push(json!({"type":"field","inboundTag":["data"],"outboundTag":"block"}));
    routes.push(
        json!({"type":"field","inboundTag":["diagnostic"],"domain":domains,"outboundTag":"tunnel"}),
    );
    routes.push(json!({"type":"field","domain":["regexp:.+"],"outboundTag":"block"}));
    config["routing"]["rules"] = json!(routes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_uses_exact_hosts_and_only_the_private_resolver_for_subdomains() {
        use serde_json::json;

        let mut config = json!({"outbounds":[{"tag":"tunnel","settings":{}}]});
        let names = Names {
            hosts: parse_hosts("10.2.3.4 app.example").unwrap(),
            destinations: vec!["app.example".into()],
            resolver: None,
        };
        configure_bridge(&mut config, &names, None, true).unwrap();
        assert_eq!(
            config["dns"]["hosts"],
            json!({"full:app.example":"10.2.3.4"})
        );
        assert_eq!(
            config["routing"]["rules"][0]["domain"],
            json!(["full:app.example"])
        );
        assert_eq!(config["routing"]["rules"][1]["outboundTag"], "block");
        configure_bridge(&mut config, &names, Some("udp://10.2.3.53:53"), false).unwrap();
        assert_eq!(config["dns"]["servers"].as_array().unwrap().len(), 1);
        assert_eq!(config["dns"]["servers"][0]["address"], "10.2.3.53");
        assert_eq!(config["routing"]["rules"][2]["inboundTag"], json!(["data"]));
        assert_eq!(config["routing"]["rules"][2]["outboundTag"], "block");
        assert_eq!(
            config["routing"]["rules"][3]["domain"],
            json!(["full:app.example", "domain:app.example"])
        );
    }

    #[test]
    #[ignore = "requires WGATES_TEST_XRAY pointing to the supported Xray binary"]
    fn scoped_bridge_moves_named_traffic_only_while_admitted() -> io::Result<()> {
        use serde_json::json;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        struct Server(Child);
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let xray =
            std::env::var_os("WGATES_TEST_XRAY").ok_or_else(|| invalid("missing Xray binary"))?;
        let temp = tempfile::tempdir()?;
        let backend = TcpListener::bind("127.0.0.1:0")?;
        backend.set_nonblocking(true)?;
        let port = backend.local_addr()?.port();
        let scheme = Names {
            hosts: Hosts::from([("app.example".into(), Ipv4Addr::LOCALHOST)]),
            destinations: vec!["app.example".into()],
            resolver: None,
        };
        let request = |proxy_port, name: &str| -> io::Result<TcpStream> {
            let mut socket = TcpStream::connect(("127.0.0.1", proxy_port))?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            socket.write_all(&[5, 1, 0])?;
            let mut greeting = [0; 2];
            socket.read_exact(&mut greeting)?;
            assert_eq!(greeting, [5, 0]);
            let mut destination = vec![5, 1, 0, 3, name.len() as u8];
            destination.extend_from_slice(name.as_bytes());
            destination.extend_from_slice(&port.to_be_bytes());
            socket.write_all(&destination)?;
            let mut result = [0; 10];
            socket.read_exact(&mut result)?;
            assert_eq!(result[..4], [5, 0, 0, 1]);
            socket.write_all(b"query")?;
            Ok(socket)
        };
        for gate in [true, false] {
            let proxy_port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            let mut config = json!({
                "log":{"loglevel":"warning"},
                "inbounds":[{"tag":"data","listen":"127.0.0.1","port":proxy_port,"protocol":"socks"}],
                "outbounds":[{"tag":"tunnel","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["0.0.0.0/0","::/0"]}]}},
                    {"tag":"block","protocol":"blackhole"}]
            });
            configure_bridge(&mut config, &scheme, None, gate)?;
            let file = temp.path().join("bridge.json");
            std::fs::write(&file, serde_json::to_vec(&config)?)?;
            let mut process = Server(
                Command::new(&xray)
                    .args(["run", "-config"])
                    .arg(&file)
                    .stdout(Stdio::null())
                    .spawn()?,
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            while TcpStream::connect(("127.0.0.1", proxy_port)).is_err() {
                assert!(process.0.try_wait()?.is_none() && Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            if gate {
                let mut socket = request(proxy_port, "app.example")?;
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut upstream = loop {
                    match backend.accept() {
                        Ok((upstream, _)) => break upstream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => return Err(error),
                    }
                };
                upstream.set_nonblocking(false)?;
                upstream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut data = [0; 5];
                upstream.read_exact(&mut data)?;
                assert_eq!(&data, b"query");
                upstream.write_all(b"reply")?;
                socket.read_exact(&mut data)?;
                assert_eq!(&data, b"reply");
            }
            let name = if gate {
                "child.app.example"
            } else {
                "app.example"
            };
            if let Ok(mut socket) = request(proxy_port, name) {
                assert!(socket.read_exact(&mut [0]).is_err());
            }
            assert!(
                matches!(backend.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        }
        Ok(())
    }

    #[test]
    fn hosts_normalize_aliases_and_reject_conflicts() {
        let hosts = parse_hosts(
            "# private\n10.2.3.4 APP.example. alias.example # note\n10.2.3.4 app.example\n",
        )
        .unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts["app.example"], Ipv4Addr::new(10, 2, 3, 4));
        assert!(parse_hosts("10.2.3.4 app.example\n10.2.3.5 app.example").is_err());
        assert!(parse_hosts("127.0.0.1 app.example").is_err());
        assert!(parse_hosts("10.2.3.4 *.example").is_err());
    }
}
