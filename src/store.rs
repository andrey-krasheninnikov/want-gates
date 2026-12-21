use crate::policy::{Probes, Resolver, Rule, destination};
use crate::{invalid, secure_directory};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const MAX_PROFILE: usize = 1024 * 1024;
const MAX_CONFIG: usize = 16 * 1024 * 1024;
const PAGE_SIZE: usize = 100;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub revision: u64,
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default)]
    pub probes: Probes,
    #[serde(default)]
    pub fallbacks: Vec<String>,
    #[serde(default)]
    pub healthcheck: Option<crate::health::Healthcheck>,
    #[serde(default, skip_serializing_if = "crate::scope::Hosts::is_empty")]
    pub hosts: crate::scope::Hosts,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub id: String,
    pub group_id: String,
    pub name: String,
    pub protocol: String,
    pub revision: u64,
    pub profile_ref: String,
    #[serde(default = "crate::capability::defaults")]
    pub allowed_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    schema_version: u64,
    pub revision: u64,
    pub groups: Vec<Group>,
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<crate::scope::RoutingScope>,
}

pub struct Store {
    root: PathBuf,
    config: Config,
    _lock: File,
}

pub fn private_read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.mode() & 0o600 != 0o600
    {
        return Err(invalid(
            "state files must be private regular files owned by the service user",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("state file exceeds its size limit"));
    }
    Ok(bytes)
}

pub fn name(value: &Value) -> io::Result<String> {
    let name = text(value)?;
    if name.trim() != name
        || name.is_empty()
        || name.chars().count() > 128
        || name.chars().any(char::is_control)
    {
        return Err(invalid(
            "name must contain 1 to 128 characters without surrounding whitespace or controls",
        ));
    }
    Ok(name.to_owned())
}

pub fn text(value: &Value) -> io::Result<&str> {
    value
        .as_str()
        .ok_or_else(|| invalid("a required string field is missing or invalid"))
}

impl Store {
    pub fn open(root: &Path) -> io::Result<Self> {
        let lock = File::open(root)?;
        // SAFETY: the descriptor stays open for the lifetime of Store; flock changes only its advisory lock.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(invalid(
                "state directory is already in use or cannot be locked",
            ));
        }
        let config = match private_read(&root.join("config.json"), MAX_CONFIG) {
            Ok(bytes) => serde_json::from_slice::<Config>(&bytes).map_err(|_| {
                invalid("invalid saved configuration; repair it offline; state was retained")
            })?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Config {
                schema_version: 1,
                revision: 0,
                groups: Vec::new(),
                connections: Vec::new(),
                rules: Vec::new(),
                scope: None,
            },
            Err(error) => return Err(error),
        };
        if !matches!(config.schema_version, 1 | 2) {
            return Err(invalid("unsupported saved configuration version"));
        }
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for group in &config.groups {
            if id_number(&group.id, 'g').is_none_or(|n| n > group.revision)
                || group.revision == 0
                || group.revision > config.revision
                || !ids.insert(&group.id)
                || !names.insert(&group.name)
                || name(&json!(group.name)).is_err()
            {
                return Err(invalid(
                    "invalid saved group references; state was retained",
                ));
            }
        }
        let secrets = root.join("secrets");
        match fs::symlink_metadata(&secrets) {
            Ok(_) => secure_directory(&secrets, 0o700, 0o077)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut names = std::collections::HashSet::new();
        for connection in &config.connections {
            if !matches!(
                connection.protocol.as_str(),
                "vless" | "openvpn" | "forti" | "wireguard" | "netbird"
            ) || id_number(&connection.id, 'c').is_none_or(|n| n > connection.revision)
                || connection.revision == 0
                || connection.revision > config.revision
                || !config.groups.iter().any(|g| g.id == connection.group_id)
                || !ids.insert(&connection.id)
                || !names.insert((&connection.group_id, &connection.name))
                || name(&json!(connection.name)).is_err()
                || !profile_filename(&connection.profile_ref)
                || !connection
                    .profile_ref
                    .starts_with(&format!("{}-r", connection.id))
                || connection
                    .profile_ref
                    .strip_suffix(".json")
                    .and_then(|s| s.split_once("-r"))
                    .and_then(|(_, r)| r.parse::<u64>().ok())
                    .is_none_or(|r| r > connection.revision || r == 0)
            {
                return Err(invalid(
                    "invalid saved connection references; state was retained",
                ));
            }
            if let Some(dns) = &connection.dns
                && Resolver::parse(dns)?.canonical() != *dns
            {
                return Err(invalid("invalid saved connection DNS; state was retained"));
            }
            crate::capability::validate(&connection.allowed_capabilities)?;
            let bytes = private_read(&secrets.join(&connection.profile_ref), MAX_PROFILE)?;
            let input = std::str::from_utf8(&bytes)
                .map_err(|_| invalid("invalid saved profile; state was retained"))?;
            crate::profile::parse_for(&connection.protocol, input)?;
        }
        for group in &config.groups {
            group.probes.validate()?;
            if group.primary.as_ref().is_some_and(|id| {
                !config
                    .connections
                    .iter()
                    .any(|c| &c.id == id && c.group_id == group.id)
            }) {
                return Err(invalid(
                    "invalid saved primary reference; state was retained",
                ));
            }
        }
        crate::scope::validate_config(&config)?;
        crate::health::validate_groups(&config)?;
        let mut destinations = std::collections::HashSet::new();
        for rule in &config.rules {
            if id_number(&rule.id, 'r').is_none_or(|n| n > rule.revision)
                || rule.revision == 0
                || rule.revision > config.revision
                || !ids.insert(&rule.id)
                || !destinations.insert((&rule.destination, rule.port))
                || (rule.port.is_some() && crate::policy::Domain::parse(&rule.destination).is_err())
                || !config.groups.iter().any(|g| g.id == rule.group_id)
                || destination(&rule.destination)? != rule.destination
            {
                return Err(invalid("invalid saved routing rule; state was retained"));
            }
        }
        let store = Self {
            root: root.to_owned(),
            config,
            _lock: lock,
        };
        if store.config.revision == 0
            && secrets.exists()
            && fs::read_dir(&secrets)?.next().is_some()
        {
            return Err(invalid(
                "configuration missing beside saved profiles; state was retained",
            ));
        }
        store.clean_profiles()?;
        Ok(store)
    }

    fn commit(&mut self, config: Config) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(&config)?;
        if bytes.len() > MAX_CONFIG {
            return Err(invalid("configuration exceeds 16 MiB; no changes saved"));
        }
        let destination = self.root.join("config.json");
        match private_read(&destination, MAX_CONFIG) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.config.revision == 0 => {}
            Err(error) => return Err(error),
        }
        let temporary = self.root.join(format!(
            ".config-{}-{}.tmp",
            std::process::id(),
            config.revision
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &destination)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        self.config = config;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| {
                io::Error::other(
                    "configuration saved but durability is uncertain; inspect state before retrying",
                )
            })
    }

    pub fn dispatch(&mut self, request: &Value) -> io::Result<Value> {
        let command = text(&request["command"])?;
        let fields: &[&str] = match command {
            "routing.scope" => &["scope"],
            "group.create" => &["name"],
            "group.list" => &["offset", "list_revision", "observed_digest", "page_size"],
            "group.show" | "connection.show" => &["id"],
            "group.update" => &[
                "id",
                "expected_revision",
                "name",
                "primary",
                "probes",
                "fallbacks",
                "healthcheck",
                "hosts",
            ],
            "rule.create" => &["group_id", "destination", "port"],
            "rule.list" => &["group_id", "offset", "list_revision", "page_size"],
            "rule.show" => &["id"],
            "rule.update" => &["id", "expected_revision", "group_id", "destination", "port"],
            "rule.delete" => &["id", "expected_revision"],
            "group.delete" | "connection.delete" => &["id", "expected_revision"],
            "connection.list" => &[
                "group_id",
                "sort",
                "offset",
                "list_revision",
                "observed_digest",
                "page_size",
            ],
            "connection.import" => &[
                "name",
                "group_id",
                "protocol",
                "profile",
                "dns",
                "allowed_capabilities",
            ],
            "connection.update" => &[
                "id",
                "expected_revision",
                "name",
                "group_id",
                "profile",
                "dns",
                "allowed_capabilities",
            ],
            _ => return Err(invalid("unsupported command")),
        };
        if request.as_object().is_none_or(|m| {
            m.keys()
                .any(|k| k != "api_version" && k != "command" && !fields.contains(&k.as_str()))
        }) {
            return Err(invalid("unexpected local API request field"));
        }
        match command {
            "group.list" => {
                let mut groups: Vec<_> = self.config.groups.iter().collect();
                groups.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
                return self.page(request, groups.into_iter());
            }
            "rule.list" => {
                let filter = request.get("group_id").map(text).transpose()?;
                if filter.is_some_and(|id| !self.config.groups.iter().any(|g| g.id == id)) {
                    return Err(invalid("group not found"));
                }
                let mut rules: Vec<_> = self
                    .config
                    .rules
                    .iter()
                    .filter(|r| filter.is_none_or(|id| id == r.group_id))
                    .collect();
                rules.sort_by(|a, b| (&a.destination, &a.id).cmp(&(&b.destination, &b.id)));
                return self.page(request, rules.into_iter());
            }
            "connection.list" => {
                let filter = request.get("group_id").map(text).transpose()?;
                if let Some(id) = filter
                    && !self.config.groups.iter().any(|g| g.id == id)
                {
                    return Err(invalid("group not found"));
                }
                let sort = request
                    .get("sort")
                    .map(text)
                    .transpose()?
                    .unwrap_or("group");
                if sort != "group" && sort != "name" {
                    return Err(invalid("sort must be group or name"));
                }
                let mut connections: Vec<_> = self
                    .config
                    .connections
                    .iter()
                    .filter(|c| filter.is_none_or(|id| c.group_id == id))
                    .collect();
                let group_names: HashMap<_, _> = self
                    .config
                    .groups
                    .iter()
                    .map(|group| (group.id.as_str(), group.name.as_str()))
                    .collect();
                let group_name = |id: &str| group_names[id];
                connections.sort_by(|a, b| {
                    if sort == "name" {
                        (&a.name, &a.id).cmp(&(&b.name, &b.id))
                    } else {
                        (group_name(&a.group_id), &a.name, &a.id).cmp(&(
                            group_name(&b.group_id),
                            &b.name,
                            &b.id,
                        ))
                    }
                });
                return self.page(request, connections.into_iter().map(summary));
            }
            _ => {}
        }
        let mut config = self.config.clone();
        let revision = config
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("configuration revision exhausted"))?;
        let mut new_profile = None;
        let result = match command {
            "routing.scope" => {
                let value = request
                    .get("scope")
                    .ok_or_else(|| invalid("routing scope is required"))?;
                config.scope = serde_json::from_value(value.clone())
                    .map_err(|_| invalid("invalid routing scope"))?;
                json!(config.scope)
            }
            "group.create" => {
                let name = name(&request["name"])?;
                if config.groups.iter().any(|g| g.name == name) {
                    return Err(invalid("group name already exists"));
                }
                let group = Group {
                    id: format!("g{revision}"),
                    name,
                    revision,
                    primary: None,
                    probes: Probes::default(),
                    fallbacks: Vec::new(),
                    healthcheck: None,
                    hosts: Default::default(),
                };
                config.groups.push(group.clone());
                json!(group)
            }
            "group.show" | "group.update" | "group.delete" => {
                let id = text(&request["id"])?;
                let index = config
                    .groups
                    .iter()
                    .position(|g| g.id == id)
                    .ok_or_else(|| invalid("group not found"))?;
                if command == "group.show" {
                    return Ok(json!({"data":config.groups[index]}));
                }
                if request["expected_revision"].as_u64() != Some(config.groups[index].revision) {
                    return Err(invalid("revision conflict; inspect the object and retry"));
                }
                if command == "group.delete" {
                    if config.connections.iter().any(|c| c.group_id == id)
                        || config.rules.iter().any(|r| r.group_id == id)
                    {
                        return Err(invalid(
                            "group is referenced by connections or rules; move or remove them first",
                        ));
                    }
                    json!(config.groups.remove(index))
                } else {
                    if [
                        "name",
                        "primary",
                        "probes",
                        "fallbacks",
                        "healthcheck",
                        "hosts",
                    ]
                    .iter()
                    .all(|k| request.get(k).is_none())
                    {
                        return Err(invalid("update requires name, primary or probes"));
                    }
                    if let Some(value) = request.get("name") {
                        let name = name(value)?;
                        if config.groups.iter().any(|g| g.name == name && g.id != id) {
                            return Err(invalid("group name already exists"));
                        }
                        config.groups[index].name = name;
                    }
                    if let Some(value) = request.get("primary") {
                        let primary = if value.is_null() {
                            None
                        } else {
                            Some(text(value)?.to_owned())
                        };
                        if primary.as_ref().is_some_and(|cid| {
                            !config
                                .connections
                                .iter()
                                .any(|c| &c.id == cid && c.group_id == id)
                        }) {
                            return Err(invalid("primary must be a connection in this group"));
                        }
                        config.groups[index].primary = primary;
                    }
                    if let Some(value) = request.get("probes") {
                        let probes: Probes = serde_json::from_value(value.clone())
                            .map_err(|_| invalid("invalid probe configuration"))?;
                        probes.validate()?;
                        config.groups[index].probes = probes;
                    }
                    if let Some(value) = request.get("fallbacks") {
                        config.groups[index].fallbacks = serde_json::from_value(value.clone())
                            .map_err(|_| invalid("fallbacks must be an array of connection IDs"))?;
                    }
                    if let Some(value) = request.get("healthcheck") {
                        config.groups[index].healthcheck = serde_json::from_value(value.clone())
                            .map_err(|_| invalid("invalid healthcheck configuration"))?;
                    }
                    if let Some(value) = request.get("hosts") {
                        config.groups[index].hosts = serde_json::from_value(value.clone())
                            .map_err(|_| invalid("invalid group hosts"))?;
                    }
                    config.groups[index].revision = revision;
                    json!(config.groups[index])
                }
            }
            "rule.create" | "rule.show" | "rule.update" | "rule.delete" => {
                let index = if command == "rule.create" {
                    None
                } else {
                    let id = text(&request["id"])?;
                    Some(
                        config
                            .rules
                            .iter()
                            .position(|r| r.id == id)
                            .ok_or_else(|| invalid("rule not found"))?,
                    )
                };
                if command == "rule.show" {
                    return Ok(json!({"data": config.rules[index.unwrap()]}));
                }
                if let Some(index) = index
                    && request["expected_revision"].as_u64() != Some(config.rules[index].revision)
                {
                    return Err(invalid("revision conflict; inspect the object and retry"));
                }
                if command == "rule.delete" {
                    json!(config.rules.remove(index.unwrap()))
                } else {
                    let mut rule = index.map(|i| config.rules[i].clone()).unwrap_or(Rule {
                        id: format!("r{revision}"),
                        group_id: String::new(),
                        destination: String::new(),
                        port: None,
                        revision,
                    });
                    if let Some(value) = request.get("group_id") {
                        rule.group_id = text(value)?.to_owned();
                    }
                    if let Some(value) = request.get("destination") {
                        rule.destination = destination(text(value)?)?;
                    }
                    if let Some(value) = request.get("port") {
                        rule.port = serde_json::from_value(value.clone())
                            .map_err(|_| invalid("invalid destination port"))?;
                    }
                    if rule.port.is_some()
                        && crate::policy::Domain::parse(&rule.destination).is_err()
                    {
                        return Err(invalid("destination port requires a domain rule"));
                    }
                    if rule.destination.is_empty()
                        || !config.groups.iter().any(|g| g.id == rule.group_id)
                    {
                        return Err(invalid("rule requires a valid group and destination"));
                    }
                    if let Some(other) = config.rules.iter().find(|r| {
                        r.id != rule.id && r.destination == rule.destination && r.port == rule.port
                    }) {
                        let group = |id: &str| config.groups.iter().find(|g| g.id == id).unwrap();
                        let a = group(&other.group_id);
                        let b = group(&rule.group_id);
                        return Err(invalid(&format!(
                            "destination rule already exists: {} ({}) conflicts with {} ({})",
                            a.name, a.id, b.name, b.id
                        )));
                    }
                    if command == "rule.update"
                        && ["group_id", "destination", "port"]
                            .iter()
                            .all(|k| request.get(k).is_none())
                    {
                        return Err(invalid("update requires group, destination or port"));
                    }
                    rule.revision = revision;
                    if let Some(index) = index {
                        config.rules[index] = rule.clone();
                    } else {
                        config.rules.push(rule.clone());
                    }
                    json!(rule)
                }
            }
            "connection.import" => {
                protocol(&request["protocol"])?;
                let group_id = text(&request["group_id"])?;
                if !config.groups.iter().any(|g| g.id == group_id) {
                    return Err(invalid("group not found"));
                }
                let name = name(&request["name"])?;
                if config
                    .connections
                    .iter()
                    .any(|c| c.group_id == group_id && c.name == name)
                {
                    return Err(invalid("connection name already exists in group"));
                }
                let protocol = text(&request["protocol"])?;
                let profile = crate::profile::parse_for(protocol, text(&request["profile"])?)?;
                let connection = Connection {
                    id: format!("c{revision}"),
                    group_id: group_id.to_owned(),
                    name,
                    protocol: protocol.to_owned(),
                    revision,
                    profile_ref: format!("c{revision}-r{revision}.json"),
                    dns: dns_setting(request.get("dns"))?,
                    allowed_capabilities: capability_setting(request.get("allowed_capabilities"))?,
                };
                new_profile = Some((connection.profile_ref.clone(), profile));
                config.connections.push(connection.clone());
                summary(&connection)
            }
            "connection.show" | "connection.update" | "connection.delete" => {
                let id = text(&request["id"])?;
                let index = config
                    .connections
                    .iter()
                    .position(|c| c.id == id)
                    .ok_or_else(|| invalid("connection not found"))?;
                if command == "connection.show" {
                    return Ok(json!({"data":summary(&config.connections[index])}));
                }
                if request["expected_revision"].as_u64() != Some(config.connections[index].revision)
                {
                    return Err(invalid("revision conflict; inspect the object and retry"));
                }
                if config.groups.iter().any(|g| {
                    g.primary.as_deref() == Some(id) || g.fallbacks.iter().any(|c| c == id)
                }) && (command == "connection.delete"
                    || request.get("group_id").is_some_and(|v| {
                        v.as_str() != Some(config.connections[index].group_id.as_str())
                    }))
                {
                    return Err(invalid(
                        "connection is referenced as primary or fallback; clear or change the reference first",
                    ));
                }
                if command == "connection.delete" {
                    summary(&config.connections.remove(index))
                } else {
                    if ["name", "group_id", "profile", "dns", "allowed_capabilities"]
                        .iter()
                        .all(|k| request.get(k).is_none())
                    {
                        return Err(invalid("update requires name, group or profile"));
                    }
                    let mut connection = config.connections[index].clone();
                    if let Some(value) = request.get("name") {
                        connection.name = name(value)?;
                    }
                    if let Some(value) = request.get("group_id") {
                        connection.group_id = text(value)?.to_owned();
                    }
                    if !config.groups.iter().any(|g| g.id == connection.group_id) {
                        return Err(invalid("group not found"));
                    }
                    if config.connections.iter().any(|c| {
                        c.id != id && c.group_id == connection.group_id && c.name == connection.name
                    }) {
                        return Err(invalid("connection name already exists in group"));
                    }
                    if let Some(value) = request.get("profile") {
                        let profile =
                            crate::profile::parse_for(&connection.protocol, text(value)?)?;
                        connection.profile_ref = format!("{id}-r{revision}.json");
                        new_profile = Some((connection.profile_ref.clone(), profile));
                    }
                    if request.get("dns").is_some() {
                        connection.dns = dns_setting(request.get("dns"))?;
                    }
                    if request.get("allowed_capabilities").is_some() {
                        connection.allowed_capabilities =
                            capability_setting(request.get("allowed_capabilities"))?;
                    }
                    connection.revision = revision;
                    config.connections[index] = connection.clone();
                    summary(&connection)
                }
            }
            _ => return Err(invalid("unsupported command")),
        };
        crate::scope::validate_config(&config)?;
        crate::health::validate_groups(&config)?;
        config.revision = revision;
        config.schema_version = 2;
        if let Some((reference, profile)) = &new_profile {
            let directory = self.root.join("secrets");
            secure_directory(&directory, 0o700, 0o077)?;
            let bytes = serde_json::to_vec(profile)?;
            if bytes.len() > MAX_PROFILE {
                return Err(invalid("normalized profile exceeds 1 MiB"));
            }
            let written = (|| -> io::Result<()> {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(directory.join(reference))?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                File::open(&directory)?.sync_all()?;
                File::open(&self.root)?.sync_all()
            })();
            if let Err(error) = written {
                let _ = self.clean_profiles();
                return Err(error);
            }
        }
        let previous_revision = self.config.revision;
        if let Err(error) = self.commit(config) {
            if self.config.revision == previous_revision {
                let _ = self.clean_profiles();
            }
            return Err(error);
        }
        self.clean_profiles().map_err(|_| {
            io::Error::other(
                "configuration saved; unused profile cleanup failed; inspect state before retrying",
            )
        })?;
        Ok(json!({"data":result}))
    }

    fn clean_profiles(&self) -> io::Result<()> {
        // Keep preceding profiles until the current metadata is confirmed durable, including after restart.
        File::open(&self.root)?.sync_all()?;
        let directory = self.root.join("secrets");
        let entries = match fs::read_dir(&directory) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if profile_filename(name)
                && !self
                    .config
                    .connections
                    .iter()
                    .any(|c| c.profile_ref == name)
            {
                private_read(&entry.path(), MAX_PROFILE)?;
                fs::remove_file(entry.path())?;
            }
        }
        File::open(directory)?.sync_all()
    }

    fn page<T: Serialize>(
        &self,
        request: &Value,
        items: impl ExactSizeIterator<Item = T>,
    ) -> io::Result<Value> {
        if request.get("list_revision").is_some()
            && request["list_revision"].as_u64() != Some(self.config.revision)
        {
            return Err(invalid("configuration changed during listing; retry"));
        }
        let offset = request
            .get("offset")
            .map(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
            .unwrap_or(Some(0))
            .ok_or_else(|| invalid("invalid list offset"))?;
        if offset > items.len() {
            return Err(invalid("invalid list offset"));
        }
        let page_size = request
            .get("page_size")
            .map_or(Some(PAGE_SIZE as u64), Value::as_u64)
            .filter(|size| (1..=1000).contains(size))
            .ok_or_else(|| invalid("page_size must be an integer from 1 to 1000"))?
            as usize;
        let total = items.len();
        let mut data = Vec::new();
        let mut bytes = 128;
        for item in items.skip(offset).take(page_size) {
            let item = serde_json::to_value(item)?;
            let size = serde_json::to_vec(&item)?.len() + 1;
            if bytes + size > crate::MAX_MESSAGE / 2 {
                break;
            }
            bytes += size;
            data.push(item);
        }
        let end = offset + data.len();
        if end == offset && end < total {
            return Err(invalid("list item exceeds response budget"));
        }
        Ok(json!({"data":data,"list_revision":self.config.revision,
            "next_offset":if end < total {Some(end)}else{None}}))
    }
}

fn profile_filename(name: &str) -> bool {
    let Some((connection, revision)) = name.strip_suffix(".json").and_then(|s| s.split_once("-r"))
    else {
        return false;
    };
    [connection.strip_prefix('c'), Some(revision)]
        .iter()
        .all(|s| s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())))
}
fn capability_setting(value: Option<&Value>) -> io::Result<Vec<String>> {
    let values = match value {
        None => crate::capability::defaults(),
        Some(value) => serde_json::from_value::<Vec<String>>(value.clone())
            .map_err(|_| invalid("allowed_capabilities must be an array of strings"))?,
    };
    crate::capability::validate(&values)?;
    Ok(crate::capability::ALL
        .iter()
        .filter(|v| crate::capability::permits(&values, v))
        .map(|v| (*v).to_owned())
        .collect())
}
fn dns_setting(value: Option<&Value>) -> io::Result<Option<String>> {
    value
        .filter(|v| !v.is_null())
        .map(|v| Resolver::parse(text(v)?).map(|r| r.canonical()))
        .transpose()
}

fn protocol(value: &Value) -> io::Result<()> {
    match text(value)? {
        "vless" | "openvpn" | "forti" | "wireguard" | "netbird" => Ok(()),
        _ => Err(invalid("unsupported protocol")),
    }
}
fn summary(c: &Connection) -> Value {
    json!({"id":c.id,"group_id":c.group_id,"name":c.name,"protocol":c.protocol,"revision":c.revision,
        "dns":c.dns,"allowed_capabilities":c.allowed_capabilities,"verification":{"capabilities":crate::capability::observations(c,None,false),"observed_at":null},"validation":"structural","authentication":"not_attempted"})
}

fn id_number(id: &str, prefix: char) -> Option<u64> {
    let n = id.strip_prefix(prefix)?.parse::<u64>().ok()?;
    (n > 0 && id == format!("{prefix}{n}")).then_some(n)
}

pub fn random_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn private_write(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 128 * 1024 * 1024 {
        return Err(invalid("routing state exceeds 128 MiB"));
    }
    match private_read(path, 128 * 1024 * 1024) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let temporary = path.with_file_name(format!(
        ".{}-{}.tmp",
        path.file_name().unwrap().to_string_lossy(),
        random_id()?
    ));
    let result = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(path.parent().unwrap())?.sync_all().map_err(|_| {
            io::Error::other(
                "routing state saved but durability is uncertain; inspect before retrying",
            )
        })
    })();
    if result.is_err() && temporary.exists() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
impl Store {
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn routing_input(&self) -> io::Result<crate::routing::Input> {
        let mut profiles = std::collections::BTreeMap::new();
        let mut total = 0;
        let config = crate::scope::effective(&self.config);
        for connection in &config.connections {
            let bytes = private_read(
                &self.root.join("secrets").join(&connection.profile_ref),
                MAX_PROFILE,
            )?;
            total += bytes.len();
            if total > 10 * 1024 * 1024 {
                return Err(invalid(
                    "prepared profiles exceed the panel update budget of 10 MiB",
                ));
            }
            profiles.insert(
                connection.id.clone(),
                serde_json::from_slice(&bytes)
                    .map_err(|_| invalid("invalid saved VLESS profile"))?,
            );
        }
        Ok(crate::routing::Input {
            config,
            profiles,
            native: Default::default(),
        })
    }
}
