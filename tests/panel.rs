mod common;
use common::Service;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use std::thread;
use std::time::Duration;

struct Panel {
    url: String,
    template: Arc<Mutex<Value>>,
    writes: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    failure: Arc<AtomicU8>,
    slow_route: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Panel {
    fn start() -> Self {
        Self::with_versions("3.8.5", "26.9.9")
    }

    fn with_versions(panel_version: &'static str, xray_version: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let template = Arc::new(Mutex::new(
            json!({"log":{"loglevel":"warning"},"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}),
        ));
        let writes = Arc::new(Mutex::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let failure = Arc::new(AtomicU8::new(0));
        let mode = failure.clone();
        let slow_route = Arc::new(AtomicBool::new(false));
        let slow = slow_route.clone();
        let (saved, count, stopping) = (template.clone(), writes.clone(), stop.clone());
        let thread = thread::spawn(move || {
            let mut restarting = false;
            while !stopping.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut b = [0; 4096];
                let mut length = None;
                loop {
                    let n = stream.read(&mut b).unwrap();
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&b[..n]);
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let h = String::from_utf8_lossy(&bytes[..end]);
                        let body = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|v| v.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        length = Some(end + 4 + body);
                    }
                    if length.is_some_and(|n| bytes.len() >= n) {
                        break;
                    }
                }
                let request = String::from_utf8(bytes).unwrap();
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer private-panel-token")
                );
                let path = request.split_whitespace().nth(1).unwrap();
                let mut success = true;
                let mut disconnect = false;
                let obj = match path {
                    "/panel/api/server/status" => {
                        let state = if restarting {
                            restarting = false;
                            "restarting"
                        } else {
                            "running"
                        };
                        json!({"panelVersion":panel_version,"xray":{"state":state,"version":xray_version,"errorMsg":""}})
                    }
                    "/panel/api/xray/" => {
                        json!({"xraySetting":saved.lock().unwrap().clone(),"outboundTestUrl":"https://example.org/check"})
                    }
                    "/panel/api/inbounds/list" => {
                        json!([{"id":1,"enable":true,"protocol":"vless","tag":"ingress","nodeId":null,"sniffing":"{\"enabled\":false}"}])
                    }
                    "/panel/api/xray/update" => {
                        let body = request.split_once("\r\n\r\n").unwrap().1;
                        let params: std::collections::HashMap<_, _> =
                            url::form_urlencoded::parse(body.as_bytes())
                                .into_owned()
                                .collect();
                        assert_eq!(params["outboundTestUrl"], "https://example.org/check");
                        *saved.lock().unwrap() =
                            serde_json::from_str(&params["xraySetting"]).unwrap();
                        *count.lock().unwrap() += 1;
                        match mode.swap(0, Ordering::SeqCst) {
                            1 => success = false,
                            2 => {
                                success = false;
                                saved.lock().unwrap()["log"]["intervening"] = json!("retain");
                            }
                            3 => disconnect = true,
                            4 => thread::sleep(Duration::from_millis(1500)),
                            5 => restarting = true,
                            _ => {}
                        }
                        Value::Null
                    }
                    "/panel/api/xray/routeTest" => {
                        let body = request.split_once("\r\n\r\n").unwrap().1;
                        let params: std::collections::HashMap<_, _> =
                            url::form_urlencoded::parse(body.as_bytes())
                                .into_owned()
                                .collect();
                        if !params["email"].is_empty() && slow.swap(false, Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(1500));
                        }
                        json!({"outboundTag":if params["inboundTag"].starts_with("wgates-dns-"){"wgates-block"}else if params["port"]=="53"{"wgates-dns"}else if !params["domain"].is_empty()||params["ip"].starts_with("10.40."){"wgates-block"}else{"wgates-direct"}})
                    }
                    _ => panic!("unexpected API {path}"),
                };
                if disconnect {
                    continue;
                }
                let body = json!({"success":success,"obj":obj}).to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            }
        });
        Self {
            url,
            template,
            writes,
            stop,
            failure,
            slow_route,
            thread: Some(thread),
        }
    }
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let result = t.join();
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }
}
fn command(s: &Service, args: &[&str], input: Option<&str>) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wgates"))
        .args(args)
        .arg("--socket")
        .arg(&s.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(v) = input {
        c.stdin.take().unwrap().write_all(v.as_bytes()).unwrap();
    }
    drop(c.stdin.take());
    c.wait_with_output().unwrap()
}
fn ok(s: &Service, args: &[&str], input: Option<&str>) -> Value {
    let r = command(s, args, input);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    serde_json::from_slice(&r.stdout).unwrap()
}
#[test]
fn panel_preflight_accepts_the_latest_pair_and_rejects_mixed_versions() {
    let service = Service::start();
    for (panel_version, xray_version) in [
        ("3.8.5", "26.9.9"),
        ("3.11.0", "26.10.21"),
        ("v3.12.0", "v26.11.9"),
    ] {
        let panel = Panel::with_versions(panel_version, xray_version);
        ok(
            &service,
            &["panel", "configure", "--file", "-"],
            Some(&json!({"url":panel.url,"token":"private-panel-token"}).to_string()),
        );
        let ready = ok(&service, &["panel", "preflight"], None);
        assert_eq!(
            ready["data"]["panel_version"],
            panel_version.trim_start_matches('v')
        );
        assert_eq!(
            ready["data"]["xray_version"],
            xray_version.trim_start_matches('v')
        );
    }

    for (panel_version, xray_version) in [
        ("3.11.0", "26.9.9"),
        ("3.12.0", "26.10.21"),
        ("3.11.0", "26.11.9"),
    ] {
        let mixed = Panel::with_versions(panel_version, xray_version);
        ok(
            &service,
            &["panel", "configure", "--file", "-"],
            Some(&json!({"url":mixed.url,"token":"private-panel-token"}).to_string()),
        );
        let result = command(&service, &["panel", "preflight"], None);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("incompatible deployment"));
        assert_eq!(*mixed.writes.lock().unwrap(), 0);
    }
}

#[test]
fn preview_is_private_and_apply_rejects_panel_drift() {
    let s = Service::start();
    let p = Panel::start();
    let result = ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    assert!(!result.to_string().contains("private-panel-token"));
    assert_eq!(
        ok(&s, &["panel", "preflight"], None)["data"]["panel_version"],
        "3.8.5"
    );
    let before = p.template.lock().unwrap().clone();
    let preview = ok(&s, &["routing", "preview"], None);
    assert_eq!(*p.writes.lock().unwrap(), 0);
    assert_eq!(*p.template.lock().unwrap(), before);
    assert!(!preview.to_string().contains("private-panel-token"));
    p.template.lock().unwrap()["log"]["loglevel"] = json!("error");
    let result = command(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("drift"));
    assert_eq!(*p.writes.lock().unwrap(), 0);
}

#[test]
fn apply_preserves_unrelated_settings_and_blocks_unverified_traffic() {
    let s = Service::start();
    let p = Panel::start();
    ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    let g = ok(&s, &["group", "create", "--name", "Company"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &g,
            "--destination",
            "10.40.0.0/24",
        ],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    let plan = preview["data"]["plan_id"].as_str().unwrap();
    let applied = ok(&s, &["routing", "apply", plan], None);
    assert_eq!(applied["data"]["state"], "blocked");
    assert_eq!(
        p.template.lock().unwrap()["log"],
        json!({"loglevel":"warning"})
    );
    assert_eq!(
        p.template.lock().unwrap()["outbounds"][0],
        json!({"tag":"direct","protocol":"freedom"})
    );
    let count = *p.writes.lock().unwrap();
    ok(&s, &["routing", "apply", plan], None);
    assert_eq!(*p.writes.lock().unwrap(), count);
}

fn configured_rule(s: &Service, p: &Panel) -> (String, String) {
    ok(
        s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    let g = ok(s, &["group", "create", "--name", "Company"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = ok(
        s,
        &[
            "rule",
            "create",
            "--group",
            &g,
            "--destination",
            "10.40.0.0/24",
        ],
        None,
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let preview = ok(s, &["routing", "preview"], None);
    ok(
        s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    (g, r)
}
#[test]
fn failed_acknowledgement_and_lost_response_restore_the_verified_snapshot() {
    for mode in [1, 3] {
        let s = Service::start();
        let p = Panel::start();
        let (_, rule) = configured_rule(&s, &p);
        let base = p.template.lock().unwrap().clone();
        ok(
            &s,
            &["rule", "update", &rule, "--destination", "10.40.1.0/24"],
            None,
        );
        let preview = ok(&s, &["routing", "preview"], None);
        let id = preview["data"]["plan_id"].as_str().unwrap();
        p.failure.store(mode, Ordering::SeqCst);
        assert!(
            !command(&s, &["routing", "apply", id], None)
                .status
                .success()
        );
        assert_eq!(*p.template.lock().unwrap(), base);
        assert_eq!(
            ok(&s, &["routing", "status"], None)["data"]["last_observation"]["state"],
            "restored"
        );
    }
}
#[test]
fn intervening_edit_prevents_restore_and_new_preview_until_reconciled() {
    let s = Service::start();
    let p = Panel::start();
    let (_, rule) = configured_rule(&s, &p);
    let base = p.template.lock().unwrap().clone();
    ok(
        &s,
        &["rule", "update", &rule, "--destination", "10.40.1.0/24"],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    let id = preview["data"]["plan_id"].as_str().unwrap();
    p.failure.store(2, Ordering::SeqCst);
    let count = *p.writes.lock().unwrap();
    assert!(
        !command(&s, &["routing", "apply", id], None)
            .status
            .success()
    );
    assert_eq!(*p.writes.lock().unwrap(), count + 1);
    assert_eq!(p.template.lock().unwrap()["log"]["intervening"], "retain");
    assert_eq!(
        ok(&s, &["routing", "status"], None)["data"]["last_observation"]["state"],
        "recovery_required"
    );
    assert!(!command(&s, &["routing", "preview"], None).status.success());
    assert!(
        !command(&s, &["routing", "recover", id], None)
            .status
            .success()
    );
    assert_eq!(*p.writes.lock().unwrap(), count + 1);
    *p.template.lock().unwrap() = base;
    assert_eq!(
        ok(&s, &["routing", "recover", id], None)["data"]["state"],
        "restored"
    );
}

fn start_apply(s: &Service, id: &str) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_wgates"))
        .args(["routing", "apply", id, "--socket"])
        .arg(&s.socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}
fn wait_for_write(p: &Panel, previous: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while *p.writes.lock().unwrap() == previous {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}
#[test]
fn readiness_and_status_remain_responsive_while_apply_blocks_external_writes() {
    let s = Service::start();
    let p = Panel::start();
    let (_, rule) = configured_rule(&s, &p);
    ok(
        &s,
        &["rule", "update", &rule, "--destination", "10.40.1.0/24"],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    let id = preview["data"]["plan_id"].as_str().unwrap();
    p.failure.store(4, Ordering::SeqCst);
    let count = *p.writes.lock().unwrap();
    let child = start_apply(&s, id);
    wait_for_write(&p, count);
    let started = std::time::Instant::now();
    assert!(common::status(&s.socket).status.success());
    assert_eq!(ok(&s, &["routing", "status"], None)["data"]["busy"], true);
    assert!(
        !command(&s, &["group", "create", "--name", "Busy"], None)
            .status
            .success()
    );
    assert!(started.elapsed() < Duration::from_millis(900));
    assert!(child.wait_with_output().unwrap().status.success());
}
#[test]
fn interrupted_apply_requires_reconciliation_after_service_restart() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut s = Service::start();
    let p = Panel::start();
    let (_, rule) = configured_rule(&s, &p);
    let base = p.template.lock().unwrap().clone();
    ok(
        &s,
        &["rule", "update", &rule, "--destination", "10.40.1.0/24"],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    let id = preview["data"]["plan_id"].as_str().unwrap();
    let metadata = std::fs::symlink_metadata(&s.socket).unwrap();
    p.failure.store(4, Ordering::SeqCst);
    let count = *p.writes.lock().unwrap();
    let child = start_apply(&s, id);
    wait_for_write(&p, count);
    s.child.kill().unwrap();
    s.child.wait().unwrap();
    assert!(!child.wait_with_output().unwrap().status.success());
    let current = std::fs::symlink_metadata(&s.socket).unwrap();
    assert!(current.file_type().is_socket());
    assert_eq!(
        (current.dev(), current.ino()),
        (metadata.dev(), metadata.ino())
    );
    std::fs::remove_file(&s.socket).unwrap();
    s.start_again();
    let status = ok(&s, &["routing", "status"], None);
    assert_eq!(status["data"]["busy"], false);
    assert_eq!(status["data"]["recovery_required"], true);
    assert!(!command(&s, &["routing", "preview"], None).status.success());
    assert_eq!(
        ok(&s, &["routing", "recover", id], None)["data"]["state"],
        "restored"
    );
    assert_eq!(*p.template.lock().unwrap(), base);
}

#[test]
fn preview_rejects_balancer_references_and_overlapping_selectors() {
    let s = Service::start();
    let p = Panel::start();
    configured_rule(&s, &p);
    let writes = *p.writes.lock().unwrap();
    for balancer in [
        json!({"tag":"retained", "selector":["wgates-out-c2"]}),
        json!({"tag":"retained", "selector":["wgates-"]}),
        json!({"tag":"retained", "selector":["wgates"]}),
        json!({"tag":"retained", "selector":"direct,wgates-out-c2"}),
        json!({"tag":"retained", "selector":"direct,wgates"}),
        json!({"tag":"retained", "selector":[""]}),
        json!({"tag":"retained", "selector":["direct"], "fallbackTag":"wgates-direct"}),
    ] {
        p.template.lock().unwrap()["routing"]["balancers"] = json!([balancer]);
        let result = command(&s, &["routing", "preview"], None);
        assert!(
            !result.status.success(),
            "accepted managed balancer reference"
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("reference reserved"));
        assert_eq!(*p.writes.lock().unwrap(), writes);
    }
    p.template.lock().unwrap()["routing"]["balancers"] =
        json!([{"tag":"retained", "selector":["direct"]}]);
    ok(&s, &["routing", "preview"], None);
    p.template.lock().unwrap()["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"field", "inboundTag":"other,wgates-probe", "outboundTag":"direct"}));
    assert!(!command(&s, &["routing", "preview"], None).status.success());
    assert_eq!(*p.writes.lock().unwrap(), writes);
}

#[test]
fn domain_preview_includes_connection_dns_without_changing_the_panel() {
    let s = Service::start();
    let p = Panel::start();
    ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    p.template.lock().unwrap()["dns"] = json!({"servers":["1.1.1.1"],"hosts":{"unrelated.example":"192.0.2.4"},"disableCache":false});
    let group = ok(&s, &["group", "create", "--name", "Company"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let connection = ok(&s, &["connection","import","--group",&group,"--name","VPN","--protocol","vless","--file","-","--dns","udp://10.53.0.53:53"],Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    ok(
        &s,
        &[
            "group",
            "update",
            &group,
            "--primary",
            &connection,
            "--probe-file",
            "-",
        ],
        Some(r#"{"dns":{"query_name":"health.corp.example","query_type":"A"}}"#),
    );
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &group,
            "--destination",
            "corp.example",
        ],
        None,
    );
    let before = p.template.lock().unwrap().clone();
    let preview = ok(&s, &["routing", "preview"], None);
    assert_eq!(preview["data"]["dns"][0]["server"], "udp://10.53.0.53:53");
    assert_eq!(preview["data"]["dns"][0]["group_id"], group);
    assert_eq!(*p.template.lock().unwrap(), before);
    assert_eq!(*p.writes.lock().unwrap(), 0);
    assert!(!preview.to_string().contains("private-panel-token"));
}

#[test]
fn blocked_domains_preserve_dns_and_panel_normalization() {
    let s = Service::start();
    let p = Panel::start();
    ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    let foreign = json!({"servers":["1.1.1.1",{"address":"tcp://[::ffff:192.168.1.53]:53","skipFallback":false}],"hosts":{"unrelated.example":"192.0.2.4"},"disableCache":false});
    {
        let mut t = p.template.lock().unwrap();
        t["dns"] = foreign.clone();
        t["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"blocked","protocol":"blackhole"}));
        t["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"field","ip":"geoip:private","outboundTag":"blocked"}));
    }
    p.template.lock().unwrap()["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"field","ip":"10.53.0.53","port":"53","outboundTag":"direct"}));
    let group = ok(&s, &["group", "create", "--name", "Private company"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let c=ok(&s,&["connection","import","--group",&group,"--name","VPN","--protocol","vless","--file","-","--dns","udp://10.53.0.53:53"],Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    ok(&s, &["group", "update", &group, "--primary", &c], None);
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &group,
            "--destination",
            "corp.example",
        ],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    assert_eq!(
        preview["data"]["panel_dns_rules"],
        json!([
        {"type":"field","ruleTag":"xui-dns-allow","ip":["10.53.0.53","192.168.1.53"],"port":"53","outboundTag":"direct"}])
    );
    let result = ok(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        result["data"]["capabilities"][&group]["dns"],
        "probe_missing"
    );
    let template = p.template.lock().unwrap().clone();
    assert_eq!(template["dns"]["hosts"], foreign["hosts"]);
    assert_eq!(template["dns"]["disableCache"], false);
    assert_eq!(template["dns"]["servers"][1], foreign["servers"][0]);
    assert_eq!(template["dns"]["servers"][2], foreign["servers"][1]);
    assert_eq!(template["dns"]["servers"][0]["finalQuery"], true);
    assert_eq!(template["dns"]["servers"][0]["disableCache"], true);
    let dns = template["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "wgates-dns")
        .unwrap();
    assert_eq!(
        dns["settings"]["rules"][0],
        json!({"domain":["domain:corp.example"],"action":"return","rCode":5})
    );
    let plan = ok(&s, &["routing", "preview"], None);
    assert!(!plan["data"]["plan_id"].as_str().unwrap().is_empty());
}

#[test]
fn unsafe_dns_context_is_rejected_without_panel_writes() {
    let s = Service::start();
    let p = Panel::start();
    ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    let group = ok(&s, &["group", "create", "--name", "Company"], None)["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &group,
            "--destination",
            "corp.example",
        ],
        None,
    );
    let base = p.template.lock().unwrap().clone();
    for dns in [
        json!([]),
        json!({"servers":"1.1.1.1"}),
        json!({"script":"policy.lua"}),
        json!({"useSystemHosts":true}),
        json!({"queryStrategy":"UseIPv4"}),
        json!({"disableFallback":true}),
        json!({"disableFallback":true,"servers":["1.1.1.1"]}),
        json!({"servers":[{"address":"1.1.1.1","domains":["full:retained.example"],"skipFallback":true}]}),
        json!({"hosts":{"full:health.corp.example":"10.0.0.1"}}),
        json!({"hosts":{"regexp:.*":"10.0.0.1"}}),
    ] {
        p.template.lock().unwrap()["dns"] = dns;
        let before = p.template.lock().unwrap().clone();
        let rejected = command(&s, &["routing", "preview"], None);
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("DNS"),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert_eq!(*p.template.lock().unwrap(), before);
    }
    {
        let mut template = p.template.lock().unwrap();
        *template = base.clone();
        template["dns"] = json!({"servers":["10.0.0.53",{"address":"tcp://10.0.0.54:5353"}]});
        template["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"blocked","protocol":"blackhole"}));
        template["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"field","ip":["geoip:private"],"outboundTag":"blocked"}));
    }
    let before = p.template.lock().unwrap().clone();
    let rejected = command(&s, &["routing", "preview"], None);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("private DNS port"));
    assert_eq!(*p.template.lock().unwrap(), before);
    *p.template.lock().unwrap() = base;
    p.template.lock().unwrap()["routing"]["domainStrategy"] = json!("IPOnDemand");
    assert!(!command(&s, &["routing", "preview"], None).status.success());
    assert_eq!(*p.writes.lock().unwrap(), 0);
}

#[test]
fn preview_explains_limits_and_prepares_each_connection_without_panel_writes() {
    let s = Service::start();
    let p = Panel::start();
    let (group, rule) = configured_rule(&s, &p);
    let id = ok(&s, &["connection", "import", "--group", &group, "--name", "Limited", "--protocol", "vless", "--file", "-", "--capabilities", "tcp_ipv4"], Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    ok(&s, &["group", "update", &group, "--primary", &id], None);
    let writes = *p.writes.lock().unwrap();
    let before = p.template.lock().unwrap().clone();
    let preview = ok(&s, &["routing", "preview"], None);
    assert_eq!(
        preview["data"]["eligibility"][&rule]["udp_ipv4"]["reason"],
        "configured_limit"
    );
    assert_eq!(
        preview["data"]["eligibility"][&rule]["tcp_ipv4"]["reason"],
        "probe_missing"
    );
    assert_eq!(preview["data"]["prepared_connections"], json!([id]));
    assert_eq!(*p.writes.lock().unwrap(), writes);
    assert_eq!(*p.template.lock().unwrap(), before);
}

#[test]
fn connection_verification_requires_preparation_and_preserves_primary_and_panel() {
    let mut s = Service::start();
    let p = Panel::start();
    let (group, _) = configured_rule(&s, &p);
    let id = ok(&s, &["connection", "import", "--group", &group, "--name", "Reserve", "--protocol", "vless", "--file", "-", "--capabilities", "none"], Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    let before = command(&s, &["connection", "verify", &id], None);
    assert!(!before.status.success());
    assert!(String::from_utf8_lossy(&before.stderr).contains("preview and apply"));
    let preview = ok(&s, &["routing", "preview"], None);
    ok(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    let writes = *p.writes.lock().unwrap();
    let template = p.template.lock().unwrap().clone();
    let verified = ok(&s, &["connection", "verify", &id], None);
    assert_eq!(
        verified["data"]["verification"]["capabilities"]["tcp_ipv4"]["state"],
        "unsupported"
    );
    assert_eq!(
        verified["data"]["verification"]["capabilities"]["tcp_ipv4"]["reason"],
        "configured_limit"
    );
    assert!(ok(&s, &["group", "show", &group], None)["data"]["primary"].is_null());
    assert_eq!(*p.writes.lock().unwrap(), writes);
    assert_eq!(*p.template.lock().unwrap(), template);
    assert!(s.stop().success());
    s.start_again();
    assert!(
        ok(&s, &["connection", "show", &id], None)["data"]["verification"]["observed_at"].is_u64()
    );
    ok(
        &s,
        &["connection", "update", &id, "--capabilities", "tcp_ipv4"],
        None,
    );
    let changed = ok(&s, &["connection", "show", &id], None);
    assert_eq!(
        changed["data"]["verification"]["capabilities"]["tcp_ipv4"]["state"],
        "stale"
    );
    assert!(
        !command(&s, &["connection", "verify", &id], None)
            .status
            .success()
    );
    assert_eq!(*p.writes.lock().unwrap(), writes);
}

#[test]
fn unreadable_verification_does_not_hide_routing_status_or_overwrite_evidence() {
    use std::os::unix::fs::PermissionsExt;
    let s = Service::start();
    let p = Panel::start();
    let (group, _) = configured_rule(&s, &p);
    let id = ok(&s, &["connection", "import", "--group", &group, "--name", "Unverified", "--protocol", "vless", "--file", "-"], Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    let path = s.state.join("routing/connections.json");
    std::fs::write(&path, b"invalid verification").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        ok(&s, &["connection", "show", &id], None)["data"]["verification"]["state"],
        "unknown"
    );
    let status = ok(&s, &["routing", "status"], None);
    assert_eq!(
        status["data"]["connection_verifications"]["state"],
        "unknown"
    );
    assert_eq!(status["data"]["last_observation"]["state"], "blocked");
    assert_eq!(std::fs::read(&path).unwrap(), b"invalid verification");
}

#[test]
fn disabled_dns_transport_has_the_same_reason_after_apply_and_verify() {
    let s = Service::start();
    let p = Panel::start();
    let (group, _) = configured_rule(&s, &p);
    let id = ok(&s, &["connection", "import", "--group", &group, "--name", "Disabled", "--protocol", "vless", "--file", "-", "--capabilities", "none", "--dns", "udp://10.40.0.53:53"], Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    ok(
        &s,
        &[
            "group",
            "update",
            &group,
            "--primary",
            &id,
            "--probe-file",
            "-",
        ],
        Some(r#"{"dns":{"query_name":"health.corp.test","query_type":"A"}}"#),
    );
    ok(
        &s,
        &[
            "rule",
            "create",
            "--group",
            &group,
            "--destination",
            "corp.test",
        ],
        None,
    );
    let preview = ok(&s, &["routing", "preview"], None);
    let applied = ok(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        applied["data"]["capabilities"][&group]["dns"],
        "configured_limit"
    );
    let after_apply =
        ok(&s, &["connection", "show", &id], None)["data"]["verification"]["dns"].clone();
    let verified = ok(&s, &["connection", "verify", &id], None);
    assert_eq!(verified["data"]["verification"]["dns"], after_apply);
    assert_eq!(after_apply["state"], "unsupported");
}

#[test]
fn apply_waits_for_a_transient_xray_restart_before_claiming_running_state() {
    let s = Service::start();
    let p = Panel::start();
    ok(
        &s,
        &["panel", "configure", "--file", "-"],
        Some(&json!({"url":p.url,"token":"private-panel-token"}).to_string()),
    );
    let preview = ok(&s, &["routing", "preview"], None);
    p.failure.store(5, Ordering::SeqCst);
    let applied = ok(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(applied["data"]["state"], "applied");
}

#[test]
fn exhausted_health_budget_records_a_failure_without_stopping_automation() {
    let s = Service::start();
    let p = Panel::start();
    let (group, _) = configured_rule(&s, &p);
    let id=ok(&s,&["connection","import","--group",&group,"--name","VPN","--protocol","vless","--file","-"],Some("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none"))["data"]["id"].as_str().unwrap().to_owned();
    ok(
        &s,
        &[
            "group",
            "update",
            &group,
            "--primary",
            &id,
            "--healthcheck-file",
            "-",
        ],
        Some(
            r#"{"target":"tcp://10.40.0.10:443","expect_hex":"5353482d","required_capabilities":["tcp_ipv4"],"timeout_seconds":1}"#,
        ),
    );
    p.slow_route.store(true, Ordering::SeqCst);
    let preview = ok(&s, &["routing", "preview"], None);
    let applied = ok(
        &s,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(applied["data"]["state"], "blocked");
    let status = ok(&s, &["routing", "status"], None);
    assert!(status["data"]["health"]["error"].is_null());
    assert_eq!(
        status["data"]["health"]["groups"][0]["connections"][&id]["reason"],
        "probe_timed_out"
    );
}

fn local_request(service: &Service, mut request: Value) -> Value {
    use std::os::unix::net::UnixStream;

    request["api_version"] = json!(1);
    let mut stream = UnixStream::connect(&service.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    writeln!(stream, "{request}").unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn native_sign_in_rejects_an_outdated_connection_revision() {
    let service = Service::start();
    let group = ok(&service, &["group", "create", "--name", "Office"], None);
    let connection = ok(
        &service,
        &[
            "connection",
            "import",
            "--group",
            group["data"]["id"].as_str().unwrap(),
            "--name",
            "NetBird fixture",
            "--protocol",
            "netbird",
            "--file",
            "-",
        ],
        Some(r#"{"management_url":"https://management.example.test","mode":"private"}"#),
    );
    let id = &connection["data"]["id"];
    let revision = connection["data"]["revision"].as_u64().unwrap();
    let stale = local_request(
        &service,
        json!({"command":"connection.auth-status","id":id,"expected_revision":revision-1}),
    );
    assert!(
        stale["error"]
            .as_str()
            .unwrap()
            .contains("revision conflict")
    );
    let current = local_request(
        &service,
        json!({"command":"connection.auth-status","id":id,"expected_revision":revision}),
    );
    assert!(
        current["error"]
            .as_str()
            .unwrap()
            .contains("requires a current routing preview and apply")
    );
}

#[test]
fn compact_status_exposes_pending_recovery_without_a_selection_token() {
    let service = Service::start();
    let panel = Panel::start();
    configured_rule(&service, &panel);
    let preview = ok(&service, &["routing", "preview"], None);
    ok(
        &service,
        &[
            "routing",
            "apply",
            preview["data"]["plan_id"].as_str().unwrap(),
        ],
        None,
    );
    let path = service.state.join("routing/journal.json");
    let mut journal: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let interrupted = "00000000000000000000000000000015";
    journal["phase"] = json!("applying");
    journal["plan"]["id"] = json!(interrupted);
    std::fs::write(&path, journal.to_string()).unwrap();

    let reply = local_request(&service, json!({"command":"routing.status","summary":true}));
    let summary = &reply["data"];
    assert_eq!(summary["recovery_required"], true);
    assert!(summary["observed_digest"].is_null());
    assert_eq!(summary["recovery_plan_id"], interrupted);
}
