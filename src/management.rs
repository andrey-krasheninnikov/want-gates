use crate::{API_VERSION, HELP, invalid, read_message, write_message};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

fn read_bounded(path: &OsString, limit: usize) -> io::Result<Vec<u8>> {
    let source: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(std::fs::File::open(path)?)
    };
    let mut bytes = Vec::new();
    source.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("input file exceeds size limit"));
    }
    Ok(bytes)
}

pub fn run(kind: &str, mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let action = args
        .next()
        .ok_or_else(|| invalid("a management action is required; run wgates --help"))?;
    if action == "--help" || action == "-h" {
        print!("{HELP}");
        return Ok(());
    }
    let action = action.to_str().ok_or_else(|| invalid("invalid action"))?;
    let allowed: &[&str] = match (kind, action) {
        ("group", "create") => &["--name"],
        ("group", "update") => &[
            "--name",
            "--primary",
            "--probe-file",
            "--fallbacks",
            "--healthcheck-file",
            "--hosts-file",
        ],
        ("rule", "create" | "update") => &["--group", "--destination", "--port"],
        ("rule", "list") => &["--group"],
        ("panel", "configure") | ("routing", "scope") => &["--file"],
        ("panel", "preflight") | ("routing", "preview" | "status" | "apply" | "recover") => &[],
        ("routing", "diagnose") => &["--capability", "--probe", "--port"],
        ("routing", "logs") => &["--limit"],
        ("rule", "show" | "delete") => &[],
        ("group", "list" | "show" | "delete") => &[],
        ("connection", "import") => &[
            "--name",
            "--group",
            "--protocol",
            "--file",
            "--dns",
            "--capabilities",
        ],
        ("connection", "update") => &["--name", "--group", "--file", "--dns", "--capabilities"],
        ("connection", "list") => &["--group", "--sort"],
        ("connection", "login") => &["--file", "--remember"],
        ("connection", "logout" | "restart" | "forget-auth") => &[],
        ("connection", "show" | "delete" | "verify") => &[],
        _ => return Err(invalid("unsupported management action; run wgates --help")),
    };
    let id = if matches!(
        action,
        "show"
            | "update"
            | "delete"
            | "apply"
            | "recover"
            | "verify"
            | "login"
            | "logout"
            | "restart"
            | "forget-auth"
            | "diagnose"
    ) {
        Some(args.next().ok_or_else(|| {
            invalid(if action == "diagnose" {
                "destination is required"
            } else {
                "object ID is required"
            })
        })?)
    } else {
        None
    };
    let mut options = BTreeMap::new();
    let mut socket = PathBuf::from("/run/wgates/control.sock");
    while let Some(option) = args.next() {
        if option == "--help" || option == "-h" {
            print!("{HELP}");
            return Ok(());
        }
        let option = option
            .to_str()
            .ok_or_else(|| invalid("invalid option"))?
            .to_owned();
        if option != "--socket" && !allowed.contains(&option.as_str()) {
            return Err(invalid("unknown option; run wgates --help"));
        }
        if matches!(option.as_str(), "--remember" | "--probe") {
            if options.insert(option, OsString::from("true")).is_some() {
                return Err(invalid("duplicate option"));
            }
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| invalid("option requires a value"))?;
        if options.insert(option.clone(), value.clone()).is_some() {
            return Err(invalid("duplicate option"));
        }
        if option == "--socket" {
            socket = value.into();
        }
    }
    if !socket.is_absolute() {
        return Err(invalid("socket path must be absolute"));
    }
    let mut request = json!({"api_version":API_VERSION,"command":format!("{kind}.{action}")});
    if let Some(id) = id {
        request[if matches!(action, "apply" | "recover") {
            "plan_id"
        } else if action == "diagnose" {
            "destination"
        } else {
            "id"
        }] = json!(id.to_str().ok_or_else(|| invalid(if action == "diagnose" {
            "invalid destination"
        } else {
            "invalid object ID"
        }))?);
    }
    for (option, field) in [
        ("--name", "name"),
        ("--group", "group_id"),
        ("--protocol", "protocol"),
        ("--sort", "sort"),
        ("--destination", "destination"),
        ("--primary", "primary"),
        ("--dns", "dns"),
        ("--capability", "capability"),
    ] {
        if let Some(value) = options.get(option) {
            request[field] = json!(
                value
                    .to_str()
                    .ok_or_else(|| invalid("option must be valid UTF-8"))?
            );
        }
    }
    if kind == "group" && action == "create" && request.get("name").is_none() {
        return Err(invalid("--name is required"));
    }
    if let Some(value) = options.get("--port") {
        request["port"] = if value == "-" && action == "update" {
            Value::Null
        } else {
            json!(
                value
                    .to_str()
                    .and_then(|v| v.parse::<std::num::NonZeroU16>().ok())
                    .ok_or_else(|| invalid("port must be 1 through 65535"))?
            )
        };
    }
    if let Some(value) = options.get("--limit") {
        request["limit"] = json!(
            value
                .to_str()
                .and_then(|limit| limit.parse::<u64>().ok())
                .ok_or_else(|| invalid("invalid log limit"))?
        );
    }
    if let Some(value) = options.get("--capabilities") {
        request["allowed_capabilities"] = json!(crate::capability::parse(
            value
                .to_str()
                .ok_or_else(|| invalid("capabilities must be UTF-8"))?
        )?);
    }
    if request["dns"] == "-" {
        request["dns"] = Value::Null;
    }
    if request["primary"] == "-" {
        request["primary"] = Value::Null;
    }
    if let Some(value) = options.get("--fallbacks") {
        let value = value
            .to_str()
            .ok_or_else(|| invalid("fallbacks must be UTF-8"))?;
        request["fallbacks"] = if value == "-" {
            json!([])
        } else {
            json!(value.split(',').collect::<Vec<_>>())
        };
    }
    if let Some(path) = options.get("--hosts-file") {
        let bytes = read_bounded(path, crate::scope::MAX_HOSTS_FILE)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("hosts file must be UTF-8"))?;
        request["hosts"] = json!(crate::scope::parse_hosts(text)?);
    }
    if kind == "routing" && action == "scope" {
        let path = options
            .get("--file")
            .ok_or_else(|| invalid("--file is required"))?;
        request["scope"] = serde_json::from_slice(&read_bounded(path, 64 * 1024)?)
            .map_err(|_| invalid("invalid routing scope JSON"))?;
    }
    for (option, field) in [
        ("--probe-file", "probes"),
        ("--healthcheck-file", "healthcheck"),
    ] {
        if let Some(path) = options.get(option) {
            let source: Box<dyn Read> = if path == "-" {
                Box::new(io::stdin())
            } else {
                Box::new(std::fs::File::open(path)?)
            };
            let mut bytes = Vec::new();
            let limit = if field == "healthcheck" {
                128 * 1024
            } else {
                64 * 1024
            };
            source.take(limit as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > limit {
                return Err(invalid(if field == "healthcheck" {
                    "healthcheck configuration exceeds 128 KiB"
                } else {
                    "probe configuration exceeds 64 KiB"
                }));
            }
            request[field] =
                serde_json::from_slice(&bytes).map_err(|_| invalid("invalid probe JSON"))?;
        }
    }
    if action == "import"
        && ["--name", "--group", "--protocol", "--file"]
            .iter()
            .any(|key| !options.contains_key(*key))
    {
        return Err(invalid(
            "import requires --name, --group, --protocol and --file",
        ));
    }
    if let Some(path) = options
        .get("--file")
        .filter(|_| !(kind == "routing" && action == "scope"))
    {
        let source: Box<dyn Read> = if path == "-" {
            Box::new(io::stdin())
        } else {
            Box::new(std::fs::File::open(path)?)
        };
        let mut bytes = Vec::new();
        source
            .take(crate::store::MAX_PROFILE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > crate::store::MAX_PROFILE {
            return Err(invalid("profile exceeds 1 MiB"));
        }
        if action == "login" {
            request["credentials"] = crate::profile::strict_json(
                std::str::from_utf8(&bytes).map_err(|_| invalid("invalid authentication JSON"))?,
            )?;
        } else if kind == "panel" {
            request["settings"] = serde_json::from_slice(&bytes)
                .map_err(|_| invalid("invalid panel settings JSON"))?;
        } else {
            let source =
                String::from_utf8(bytes).map_err(|_| invalid("profile must be valid UTF-8"))?;
            let protocol = if kind == "connection" && action == "update" {
                exchange(&socket, &json!({"api_version":API_VERSION,"command":"connection.show","id":request["id"]}))?["data"]["protocol"].as_str().unwrap_or("").to_owned()
            } else {
                request["protocol"].as_str().unwrap_or("").to_owned()
            };
            request["profile"] = json!(if protocol == "openvpn" {
                crate::openvpn::bundle(
                    &source,
                    if path == "-" {
                        None
                    } else {
                        Some(
                            std::path::Path::new(path)
                                .parent()
                                .filter(|p| !p.as_os_str().is_empty())
                                .unwrap_or(std::path::Path::new(".")),
                        )
                    },
                )?
            } else if protocol == "forti" {
                crate::forti::bundle(
                    &source,
                    if path == "-" {
                        None
                    } else {
                        Some(
                            std::path::Path::new(path)
                                .parent()
                                .filter(|p| !p.as_os_str().is_empty())
                                .unwrap_or(std::path::Path::new(".")),
                        )
                    },
                )?
            } else {
                source
            });
        }
    }
    if options.contains_key("--probe") {
        request["probe"] = json!(true);
    }
    if options.contains_key("--remember") {
        if request.get("credentials").is_none() {
            return Err(invalid(
                "--remember requires --file with authentication input",
            ));
        }
        request["remember"] = json!(true);
    }
    if matches!(action, "update" | "delete") {
        let current = exchange(
            &socket,
            &json!({"api_version":API_VERSION,"command":format!("{kind}.show"),"id":request["id"]}),
        )?;
        request["expected_revision"] = current["data"]["revision"]
            .as_u64()
            .map(Value::from)
            .ok_or_else(|| invalid("invalid object revision in service response"))?;
    }
    let mut response = exchange(&socket, &request)?;
    if action == "list" {
        let mut all = response["data"]
            .as_array()
            .ok_or_else(|| invalid("invalid list response"))?
            .clone();
        let revision = response["list_revision"]
            .as_u64()
            .ok_or_else(|| invalid("invalid list revision"))?;
        let mut previous_offset = 0;
        while !response["next_offset"].is_null() {
            let offset = response["next_offset"]
                .as_u64()
                .filter(|n| *n > previous_offset)
                .ok_or_else(|| invalid("invalid list continuation"))?;
            previous_offset = offset;
            request["offset"] = json!(offset);
            request["list_revision"] = json!(revision);
            response = exchange(&socket, &request)?;
            if response["list_revision"].as_u64() != Some(revision) {
                return Err(invalid("configuration changed during listing; retry"));
            }
            all.extend(
                response["data"]
                    .as_array()
                    .ok_or_else(|| invalid("invalid list response"))?
                    .iter()
                    .cloned(),
            );
        }
        response = json!({"api_version":API_VERSION,"data":all});
    }
    println!("{response}");
    Ok(())
}

fn exchange(socket: &std::path::Path, request: &Value) -> io::Result<Value> {
    let mut stream = UnixStream::connect(socket).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot reach {}: {error}; start wgates.service and check socket access",
                socket.display()
            ),
        )
    })?;
    write_message(&mut stream, request)?;
    let response = if request["command"].as_str().is_some_and(|s| {
        s.starts_with("routing.")
            || s == "panel.preflight"
            || s == "connection.verify"
            || matches!(
                s,
                "connection.login"
                    | "connection.logout"
                    | "connection.restart"
                    | "connection.forget-auth"
            )
    }) {
        crate::read_message_with_timeout(&mut stream, std::time::Duration::from_secs(330))?
    } else {
        read_message(&mut stream)?
    };
    if response["api_version"].as_u64() != Some(API_VERSION) {
        return Err(invalid("incompatible local API version; expected 1"));
    }
    if let Some(error) = response.get("error") {
        return Err(invalid(
            error
                .as_str()
                .unwrap_or("local service rejected the request"),
        ));
    }
    if response.get("data").is_none() {
        return Err(invalid("invalid service response"));
    }
    Ok(response)
}
