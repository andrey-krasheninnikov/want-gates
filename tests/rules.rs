mod common;
use common::Service;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn run(service: &Service, args: &[&str], input: Option<&str>) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wgates"))
        .args(args)
        .arg("--socket")
        .arg(&service.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}
fn ok(service: &Service, args: &[&str], input: Option<&str>) -> Value {
    let result = run(service, args, input);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}
#[test]
fn rules_and_primary_keep_references_and_survive_restart() {
    let mut s = Service::start();
    let group = ok(&s, &["group", "create", "--name", "Company"], None)["data"].clone();
    let gid = group["id"].as_str().unwrap();
    let connection=ok(&s,&["connection","import","--group",gid,"--name","VPN","--protocol","vless","--file","-"],Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"].clone();
    let cid = connection["id"].as_str().unwrap();
    let group = ok(&s, &["group", "update", gid, "--primary", cid], None);
    assert_eq!(group["data"]["primary"], cid);
    let rule = ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            gid,
            "--destination",
            "10.20.30.44/24",
        ],
        None,
    )["data"]
        .clone();
    let rid = rule["id"].as_str().unwrap();
    assert_eq!(rule["destination"], "10.20.30.0/24");
    let duplicate = run(
        &s,
        &[
            "rule",
            "create",
            "--group",
            gid,
            "--destination",
            "10.20.30.1/24",
        ],
        None,
    );
    assert!(!duplicate.status.success());
    assert!(
        !run(&s, &["connection", "delete", cid], None)
            .status
            .success()
    );
    assert!(!run(&s, &["group", "delete", gid], None).status.success());
    let v6 = ok(
        &s,
        &["rule", "create", "--group", gid, "--destination", "fd00::1"],
        None,
    );
    assert_eq!(v6["data"]["destination"], "fd00::1/128");
    assert!(s.stop().success());
    s.start_again();
    assert_eq!(
        ok(&s, &["group", "show", gid], None)["data"]["primary"],
        cid
    );
    assert_eq!(ok(&s, &["rule", "show", rid], None)["data"], rule);
    ok(&s, &["group", "update", gid, "--primary", "-"], None);
    ok(&s, &["connection", "delete", cid], None);
    let result = run(&s, &["group", "delete", gid], None);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("rules"));
    assert_eq!(
        ok(&s, &["rule", "list"], None)["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn invalid_rules_and_probe_changes_do_not_save_partial_state() {
    let s = Service::start();
    let group = ok(&s, &["group", "create", "--name", "Company"], None)["data"].clone();
    let id = group["id"].as_str().unwrap();
    for destination in [
        "https://example.org",
        "10.0.0.1/33",
        "fd00::1/129",
        "::ffff:10.0.0.1",
        "10.0.0.0/-1",
    ] {
        assert!(
            !run(
                &s,
                &[
                    "rule",
                    "create",
                    "--group",
                    id,
                    "--destination",
                    destination
                ],
                None
            )
            .status
            .success()
        );
    }
    assert_eq!(
        ok(&s, &["rule", "list"], None)["data"],
        serde_json::json!([])
    );
    for source in [
        r#"{"tcp_ipv4":{"url":"http://example.org/"}}"#,
        r#"{"tcp_ipv4":{"url":"http://[fd00::1]/"}}"#,
        r#"{"udp_ipv4":{"server":"10.0.0.1:53","query_name":"x.test","query_type":"TXT"}}"#,
        r#"{"future":{}}"#,
        r#"{"tcp_ipv4":{"url":"http://10.0.0.1/?token=secret"}}"#,
    ] {
        assert!(
            !run(
                &s,
                &["group", "update", id, "--probe-file", "-"],
                Some(source)
            )
            .status
            .success()
        );
        assert_eq!(ok(&s, &["group", "show", id], None)["data"], group);
    }
}

#[test]
fn unsafe_routing_directory_is_rejected_without_removing_it() {
    use std::os::unix::fs::symlink;
    let mut service = Service::start();
    assert!(service.stop().success());
    let target = service.directory.path().join("unrelated");
    std::fs::create_dir(&target).unwrap();
    let routing = service.state.join("routing");
    symlink(&target, &routing).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_wgates"))
        .args(["serve", "--socket"])
        .arg(&service.socket)
        .arg("--state-dir")
        .arg(&service.state)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("unsafe routing directory was accepted");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(routing.is_symlink());
    assert!(target.is_dir());
}

#[test]
fn connection_dns_is_explicit_and_survives_restart() {
    let mut s = Service::start();
    let group = ok(&s, &["group", "create", "--name", "DNS company"], None)["data"].clone();
    let id = group["id"].as_str().unwrap();
    let connection = ok(&s, &["connection", "import", "--group", id, "--name", "Primary", "--protocol", "vless", "--file", "-", "--dns", "tcp://[fd42::53]:5353"], Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"].clone();
    let cid = connection["id"].as_str().unwrap();
    assert_eq!(connection["dns"], "tcp://[fd42::53]:5353");
    assert!(s.stop().success());
    s.start_again();
    assert_eq!(
        ok(&s, &["connection", "show", cid], None)["data"]["dns"],
        connection["dns"]
    );
    for server in [
        "https://1.1.1.1/dns-query",
        "udp://dns.example:53",
        "udp://10.0.0.1:0",
        "tcp://user:secret@10.0.0.1:53",
        "udp://10.0.0.1:53/path",
    ] {
        assert!(
            !run(&s, &["connection", "update", cid, "--dns", server], None)
                .status
                .success()
        );
        assert_eq!(
            ok(&s, &["connection", "show", cid], None)["data"]["dns"],
            connection["dns"]
        );
    }
    assert!(ok(&s, &["connection", "update", cid, "--dns", "-"], None)["data"]["dns"].is_null());
}

#[test]
fn domain_rules_are_canonical_and_conflicts_identify_both_groups() {
    let mut s = Service::start();
    let a = ok(&s, &["group", "create", "--name", "Company A"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b = ok(&s, &["group", "create", "--name", "Company B"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rule = ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &a,
            "--destination",
            "BÜCHER.Example.",
        ],
        None,
    )["data"]
        .clone();
    assert_eq!(rule["destination"], "xn--bcher-kva.example");
    let conflict = run(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &b,
            "--destination",
            "xn--bcher-kva.example",
        ],
        None,
    );
    assert!(!conflict.status.success());
    let error = String::from_utf8_lossy(&conflict.stderr);
    for expected in [&a, &b, "Company A", "Company B"] {
        assert!(error.contains(expected), "{error}");
    }
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &b,
            "--destination",
            "full:xn--bcher-kva.example",
        ],
        None,
    );
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &b,
            "--destination",
            "dev.xn--bcher-kva.example",
        ],
        None,
    );
    for invalid in [
        "*.example.com",
        "a..example",
        "-a.example",
        "https://example.com",
        "full:127.0.0.1",
        "a%2eb.example",
        "regex:.*",
        "example.com/path",
        "example.com ",
    ] {
        assert!(
            !run(
                &s,
                &["rule", "create", "--group", &a, "--destination", invalid],
                None
            )
            .status
            .success(),
            "{invalid}"
        );
    }
    assert!(s.stop().success());
    s.start_again();
    assert_eq!(
        ok(&s, &["rule", "show", rule["id"].as_str().unwrap()], None)["data"],
        rule
    );
}

#[test]
fn diagnose_reports_the_winning_rule_without_applying_policy() {
    let service = Service::start();
    let broad = ok(
        &service,
        &["group", "create", "--name", "Broad route"],
        None,
    );
    let narrow = ok(
        &service,
        &["group", "create", "--name", "Specific route"],
        None,
    );
    let broad_id = broad["data"]["id"].as_str().unwrap();
    let narrow_id = narrow["data"]["id"].as_str().unwrap();
    ok(
        &service,
        &[
            "rule",
            "create",
            "--group",
            broad_id,
            "--destination",
            "192.0.2.0/24",
        ],
        None,
    );
    let rule = ok(
        &service,
        &[
            "rule",
            "create",
            "--group",
            narrow_id,
            "--destination",
            "192.0.2.64/26",
        ],
        None,
    );
    let before = ok(&service, &["routing", "status"], None);
    let matched = ok(
        &service,
        &[
            "routing",
            "diagnose",
            "192.0.2.70",
            "--capability",
            "tcp_ipv4",
        ],
        None,
    );
    assert_eq!(matched["api_version"], 1);
    assert_eq!(matched["data"]["runtime"], "unapplied");
    assert_eq!(matched["data"]["desired"]["decision"], "blocked");
    assert_eq!(matched["data"]["desired"]["rule_id"], rule["data"]["id"]);
    assert_eq!(matched["data"]["desired"]["group_id"], narrow_id);
    assert!(matched["data"]["last_observed"].is_null());
    assert_eq!(matched["data"]["probe"]["state"], "not_requested");

    let unmatched = ok(
        &service,
        &[
            "routing",
            "diagnose",
            "example.test",
            "--capability",
            "tcp_ipv4",
        ],
        None,
    );
    assert_eq!(unmatched["data"]["desired"]["decision"], "unmatched");
    assert_eq!(ok(&service, &["routing", "status"], None), before);
}

#[test]
fn routing_logs_report_failed_operations_without_profile_contents() {
    let service = Service::start();
    let group = ok(&service, &["group", "create", "--name", "Company"], None);
    let id = group["data"]["id"].as_str().unwrap();
    let uuid = "00000000-0000-4000-8000-000000000099";
    ok(
        &service,
        &[
            "connection",
            "import",
            "--name",
            "VPN",
            "--group",
            id,
            "--protocol",
            "vless",
            "--file",
            "-",
        ],
        Some(&format!(
            "vless://{uuid}@127.0.0.1:443?encryption=none&security=none"
        )),
    );
    assert!(
        !run(&service, &["routing", "preview"], None)
            .status
            .success()
    );
    let logs = ok(&service, &["routing", "logs", "--limit", "1"], None);
    assert_eq!(logs["data"].as_array().unwrap().len(), 1);
    assert_eq!(logs["data"][0]["operation"], "routing.preview");
    assert_eq!(logs["data"][0]["outcome"], "failed");
    assert!(!logs.to_string().contains(uuid));
    assert!(
        !run(&service, &["routing", "logs", "--limit", "0"], None)
            .status
            .success()
    );
}

#[test]
fn routing_status_redacts_saved_internal_errors() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let service = Service::start();
    let sentinel = "synthetic-private-auth-value";
    let observation = serde_json::json!({
        "state": "restored_runtime_unverified",
        "running_revision": null,
        "runtime_verification_error": format!("native process reported {sentinel}"),
        "capabilities": {"g1":{"tcp_ipv4":format!("probe_failed: {sentinel}")}}
    });
    let directory = service.state.join("routing");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let path = directory.join("status.json");
    std::fs::write(&path, observation.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let status = ok(&service, &["routing", "status"], None);
    let saved = &status["data"]["last_observation"];
    assert_eq!(
        saved["runtime_verification_error"],
        "runtime_verification_failed"
    );
    assert_eq!(saved["capabilities"]["g1"]["tcp_ipv4"], "probe_failed");
    assert!(!status.to_string().contains(sentinel));
    assert!(std::fs::read_to_string(path).unwrap().contains(sentinel));
}

#[test]
fn scoped_routing_and_hosts_can_be_configured_with_cli_stdin() {
    let mut service = Service::start();
    let group = ok(&service, &["group", "create", "--name", "Company"], None);
    let id = group["data"]["id"].as_str().unwrap();
    let hosts = ok(
        &service,
        &["group", "update", id, "--hosts-file", "-"],
        Some("10.2.3.4 APP.example."),
    );
    assert_eq!(hosts["data"]["hosts"]["app.example"], "10.2.3.4");
    let payload = serde_json::json!({"ingress_tags":["work"],"group_ids":[id]}).to_string();
    let scope = ok(
        &service,
        &["routing", "scope", "--file", "-"],
        Some(&payload),
    );
    assert_eq!(scope["data"]["ingress_tags"][0], "work");
    assert!(service.stop().success());
    service.start_again();
    let loaded = ok(&service, &["group", "show", id], None);
    assert_eq!(loaded["data"]["hosts"]["app.example"], "10.2.3.4");
}

#[test]
fn scoped_port_matches_only_the_requested_destination_port() {
    let mut s = Service::start();
    let group = ok(&s, &["group", "create", "--name", "Office"], None)["data"].clone();
    let id = group["id"].as_str().unwrap();
    let scope = serde_json::json!({"ingress_tags":["work"],"group_ids":[id]});
    ok(
        &s,
        &["routing", "scope", "--file", "-"],
        Some(&scope.to_string()),
    );
    let create = |dest, port| {
        run(
            &s,
            &[
                "rule",
                "create",
                "--destination",
                dest,
                "--group",
                id,
                "--port",
                port,
            ],
            None,
        )
    };
    for (dest, port) in [
        ("full:db.example", "0"),
        ("full:db.example", "65536"),
        ("10.0.0.1", "443"),
    ] {
        assert!(!create(dest, port).status.success());
    }
    let rule = ok(
        &s,
        &[
            "rule",
            "create",
            "--destination",
            "full:db.example",
            "--group",
            id,
            "--port",
            "14444",
        ],
        None,
    )["data"]
        .clone();
    assert_eq!(rule["port"], 14444);
    assert!(!create("full:db.example", "14444").status.success());
    assert!(s.stop().success());
    s.start_again();
    let diagnose = |host, port| {
        ok(
            &s,
            &[
                "routing",
                "diagnose",
                host,
                "--port",
                port,
                "--capability",
                "tcp_ipv4",
            ],
            None,
        )["data"]["desired"]
            .clone()
    };
    assert_eq!(diagnose("db.example", "14444")["rule_id"], rule["id"]);
    assert_eq!(diagnose("db.example", "443")["decision"], "unmatched");
    assert_eq!(diagnose("alt.db.example", "14444")["decision"], "unmatched");
    ok(
        &s,
        &[
            "rule",
            "update",
            rule["id"].as_str().unwrap(),
            "--port",
            "-",
        ],
        None,
    );
    assert_eq!(diagnose("db.example", "443")["rule_id"], rule["id"]);
}
