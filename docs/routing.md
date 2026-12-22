# Domain and IP routing

Want Gates manages domain and IP/CIDR routing beside MHSanaei/3x-ui 3.12.0 with
Xray 26.11.9. It also supports 3x-ui 3.11.0 with Xray 26.10.21 and 3.8.5
with Xray 26.9.9. It controls the shared policy of enabled local VLESS inbounds. Rules
select a group; its primary or an eligible ordered fallback supplies the outgoing
VLESS or isolated native OpenVPN/Forti connection. Groups without a healthcheck retain
explicit-primary routing. See [OpenVPN](openvpn.md) and [Forti](forti.md) for native setup,
authentication, effective DNS and session verification.

## Configure and preview

Run the control service as described in [service operation](service.md).
Create a group and import a VLESS profile first. Send panel settings through a
file or stdin, never as a raw command argument:

```sh
wgates panel configure --file panel.json
wgates panel preflight
wgates group update GROUP_ID --primary CONNECTION_ID
wgates rule create --group GROUP_ID --destination 10.20.0.0/16
wgates rule create --group GROUP_ID --destination fd42:20::/64
wgates group update GROUP_ID --probe-file probes.json
wgates routing preview
wgates routing apply PLAN_ID
wgates routing status
```

The panel file contains `{"url":"http://127.0.0.1:2053/BASE/","token":"TOKEN"}`.
Use an administrative API token created in the panel. Want Gates does not
create or rotate it. HTTP is accepted only for literal loopback addresses;
HTTPS requires certificate verification. Redirects and environment proxies are
disabled. The service retains the settings privately and returns no token or
full URL. Protect input files separately.

All management commands accept `--socket PATH`. Use `--file -` or
`--probe-file -` for stdin. `wgates group update GROUP_ID --primary -` clears a
primary. A primary must belong to its group. Clear its reference before moving
or deleting the connection. Rules also prevent deleting their group.

`wgates rule list [--group GROUP_ID]`, `show`, `update`, and `delete` use the
same stable-ID and revision rules as connections. Updates accept `--group` and
`--destination`. An individual address becomes `/32` or `/128`; CIDRs are
canonicalized. Duplicate networks identify their conflicting groups and are
rejected. More-specific prefixes take
priority, including their blocking rules. IPv4-mapped IPv6 notation is rejected;
use IPv4 notation instead.

### Port-specific domain rules

For a scoped ingress, add `--port 14444` to `rule create` or `rule update`
to match only that destination port. Use `--port -` on update to clear it.
The local API accepts a numeric `port` from 1 through 65535 or null to clear.
The default covers every port. IP and CIDR rules do not accept a port.

Domain specificity takes precedence. At the same name and match type,
the matching port wins over the all-port rule. A port-specific block
uses the same constraint. Other ports continue through the remaining
rules. Include `--port` in `routing diagnose` to check a port-specific rule.
Without it, diagnosis considers only rules that cover every port.
[NetBird staging](netbird.md#stage-a-scoped-group-alongside-forti) keeps
diagnostics available while leaving the selected ingress policy in place.

## Diagnose a destination

```sh
wgates routing diagnose v4.corp.test --capability tcp_ipv4
wgates routing diagnose 10.20.30.40 --capability udp_ipv4 --probe
wgates routing logs --limit 20
```

Diagnose uses the same domain and CIDR precedence as routing. Specify one of
`tcp_ipv4`, `udp_ipv4`, `tcp_ipv6`, or `udp_ipv6`. An IP literal must use
the requested family. The response shows the desired decision and the last
observed decision, with the matching rule, ordered connection candidates,
capability limits, authentication state, DNS behavior, and health results.
Each list contains up to 64 candidates plus the selected connection if it lies
later in the list. The count includes all candidates.
A decision is unmatched, assigned to a group, or blocked. The observed
revision and `runtime` field show whether the saved policy changed or the
service is busy, unapplied, unverified, or awaiting recovery.

The default diagnosis is a policy lookup. With `--probe`, the service checks
a configured resource through the last observed selected connection. It uses
the group's applicable healthcheck or the connection probes already configured
for that group. The probe result is separate from the routing decision and
uses the configured targets. It is skipped if the applied revision or
selection is unavailable. On Linux, apply records a hash of each managed Xray
handler. Diagnostics checks the selected handler before and after the probe.
If a previous apply did not capture a handler, preview and apply to record it.
The handler inventory must fit Xray's API limit and the 16 MiB local read limit.
If the inventory cannot be read, the diagnostic still shows policy decisions.
A context change after a probe leaves the result unverified. The service uses
the installed Xray executable. Set `wgates serve --xray PATH` for a custom installation.
Diagnosis and probing leave the saved configuration and observations in place.

Logs return recent operations and outcomes with timestamps. The service
retains the latest 128 events in memory and returns 20 by default. Restarting
the control service starts an empty log. Status and logs use reason codes
for failures and omit profile secrets, panel tokens, and native client output.

## Domain rules and connection DNS

```sh
wgates rule create --group GROUP_ID --destination corp.example
wgates rule create --group OTHER_GROUP_ID --destination dev.corp.example
wgates rule create --group OTHER_GROUP_ID --destination full:corp.example
wgates connection update CONNECTION_ID --dns udp://10.20.0.53:53
wgates routing preview
wgates routing apply PLAN_ID
```

A bare domain covers itself and subdomains. `full:` matches only that name.
Names are lowercased, converted to IDNA and stripped of one final dot. Longer
names take priority; an exact rule outranks a suffix rule at the same name.
Duplicate canonical rules are rejected with both groups' names and IDs.
Wildcard, regex and URL destination syntax are not supported.

A matching domain rule takes priority over IP/CIDR, including its blocking
behavior. Xray can use the domain supplied as a VLESS destination or recovered
through configured sniffing. Safe `routeOnly` sniffing keeps the original IP
while choosing the domain's group. Without a name, only IP/CIDR rules apply;
a previous DNS answer does not assign later numeric traffic to a domain.
Encrypted or unavailable names cannot be inferred. Supply IP/CIDR rules for
traffic that carries no usable domain.

Each connection accepts one `udp://IP:port` or `tcp://IP:port` resolver, including
bracketed IPv6. Set it during import with `--dns URI` or update it later.
`--dns -` clears it. Hostname endpoints, credentials, DoH/DoT and resolver lists
are not supported. DNS settings are ordinary connection metadata, separate from
the secret VLESS profile. A change takes effect only after preview and apply.

For groups with domain rules, configure a `dns` probe in the group probe file:

```json
{"dns":{"query_name":"health.corp.example","query_type":"A"}}
```

The query name must select that group. The probe uses its configured resolver
through the primary and checks an A or AAAA answer. Missing DNS, a missing probe,
a failed check or an unverified resolver transport blocks the domain path.
IP rules retain their separate transport observations. A DNS observation proves
that probe's lookup, not the existence of every name in a zone.

Managed VLESS ingress intercepts ordinary TCP/UDP DNS on destination port 53.
Protected A/AAAA queries use only the selected connection's resolver; CNAME
chains are handled while resolving those types. A failed lookup does not try
a parent group's, another company's or the panel's resolver. Unprotected A/AAAA
queries retain the panel DNS context, including its implicit system resolver
when no servers were configured. All other query types return REFUSED on this
intercepted path, including CNAME-type, SRV, TXT, MX and HTTPS queries.

Managed resolvers disable caching and stale answers. Switching primary selects
its own resolver and tag, even when two connections use the same resolver IP.
Named outgoing requests force local resolution in this DNS context and send
only an eligible IP family to VLESS. Sniffed numeric destinations retain their
original IP and are checked against the selected group's transport capability.
DNS outside the VLESS tunnel, arbitrary encrypted DNS, and client caches remain
outside this policy. Configure clients to send protected lookups through VLESS.

Domain preflight requires `routing.domainStrategy: AsIs` and the default or
`UseIP` global DNS query strategy. It rejects DNS scripts, system hosts,
protected-name hosts overrides and unbounded hosts patterns. Panel DNS must
allow fallback and retain a server without `skipFallback`; an empty server list
keeps its implicit system resolver. Otherwise Xray could select a company
resolver for an unmatched name. A VLESS server
name must not overlap a protected domain, which could create a bootstrap cycle.
Reconcile incompatible settings in the panel; Want Gates does not silently
replace them. Existing DNS servers and other DNS fields retain their values.
The panel's automatic `xui-dns-allow` normalization is included in preview and
saved readback. Managed DNS tag routes terminate before those direct exceptions.
With the panel's `geoip:private` block, all private DNS endpoints must share one
port. The pinned panel emits duplicate `xui-dns-allow` tags for different ports,
which Xray rejects. Preview rejects that combination before changing the panel.

Preview includes group/connection resolver settings and panel DNS allow-rule
changes without exposing profiles or probe credentials. Apply and recovery
verify DNS alongside traffic and saved settings. Inspect the `dns` result inside
each group's capability observations in `routing status` after a partial result.

Preflight requires the pinned versions, accessible administrative endpoints and
a running Xray without a reported pending error. Preview rejects routing
scripts, reserved-tag collisions, references from unmanaged settings into the
managed objects, and outbound chains. Import still preserves extended outbound
JSON; apply currently requires each selected primary to be standalone.

When VLESS sniffing overrides a destination, enable `routeOnly` or disable
sniffing in 3x-ui first. Want Gates does not edit the panel's inbound records.
Keep the panel's internal `api` routing rule first. Reconcile and re-save legacy
panel settings before preview when this requirement fails.

Preview saves a private plan bound to the desired state, panel credentials,
full saved template, outbound test URL, and relevant inbound configuration.
It makes no panel update. A newer preview supersedes the preceding unused plan.
The public preview lists networks and ingress tags without profiles or secrets.

## Traffic verification and partial application

A probe file can contain these four optional entries:

```json
{
  "tcp_ipv4": {"url": "http://10.20.0.10:8080/health", "expected_status": 200},
  "udp_ipv4": {"server": "10.20.0.53:53", "query_name": "health.example", "query_type": "A"},
  "tcp_ipv6": {"url": "http://[fd42:20::10]:8080/health", "expected_status": 200},
  "udp_ipv6": {"server": "[fd42:20::53]:53", "query_name": "health.example", "query_type": "AAAA"}
}
```

Probe IP addresses do not require destination rules. Private per-connection SOCKS
credentials bind these transport checks to the selected primary; ordinary
managed routing and DNS interception are verified separately.
Use unauthenticated resources: probe settings are ordinary group metadata.
HTTP probes require literal IPs, no credentials, query or fragment, and a final
status from 200 to 599; the default expected status is 200. They follow no
redirects and consume at most 64 KiB. DNS probes require an IP:port, an ASCII
name and an A/AAAA query. They check a successful response and an answer of the
requested type. A compressed DNS question is currently rejected. Neither probe
uses a local DNS lookup for its destination.

Explicit apply first installs a candidate permitting each primary's requested
traffic. It checks actual runtime rule selection, then sends HTTP and UDP/DNS
traffic through an authenticated SOCKS listener on `127.0.0.1`. The listener's
credentials are private and its routes match the managed VLESS policy. Only
successful combinations remain enabled in the final template. Missing probes,
missing primaries and failed probes result in blackhole routes. An unavailable
connection never selects direct or another group.

The result is `applied`, `partial`, or `blocked`. These are successful
configuration outcomes; inspect the per-group capability reasons. Transport
availability does not establish that every address in a CIDR is reachable.
Connection responses expose capabilities from the last matching apply. Desired
changes produce `pending_apply`; an incomplete operation produces `unknown`.
These observations are not a continuous health guarantee.

The managed direct outbound retains Xray's default behavior. Xray 26.9.9 has a
private-target guard for VLESS-originated freedom traffic. An outgoing VPN
server must permit the private destinations being tested. Want Gates does not
reconfigure that remote server or disable its safeguards. Protected-name DNS uses the selected connection; Want Gates does not change
the outgoing server's private-target safeguards.

## Connection capability limits and verification

Import and update accept `--capabilities` with distinct `tcp_ipv4`, `udp_ipv4`,
`tcp_ipv6` and `udp_ipv6` values separated by commas. `all` restores all four
candidates; `none` disables all four. The default, including old configurations,
is `all`. A configured set is an upper bound, not proof of working traffic.

```sh
wgates connection update CONNECTION_ID --capabilities tcp_ipv4,udp_ipv4
wgates routing preview
wgates routing apply PLAN_ID
wgates connection verify CONNECTION_ID
```

Preview reports relevant combinations for each rule in `eligibility`, including
the resolver transport required by domain rules. Apply remains partial when
some combinations are restricted, untested or fail. It never selects a direct
path or another group to satisfy a missing capability.

Apply prepares every imported standalone VLESS connection, including unselected
connections, behind the existing authenticated loopback listener. Each connection
has its own diagnostic credentials and routes. These routes are available only
through that private listener and obey configured limits. Preparation retains
the 10 MiB profile budget; an incompatible additional profile can reject a plan
or cause apply recovery. Preview lists `prepared_connections`. A panel update
can restart Xray and interrupt sessions.

`connection verify` requires the current configuration to have completed
preview/apply. It uses the group's probes through that specific connection,
including its UDP/TCP DNS resolver when a DNS probe is configured. It does not
switch primary or write the panel template. Drift, pending recovery, changed
configuration or panel identity require reconciliation and another preview/apply.
Probe failures are returned as observations; preparation or operation errors
return a nonzero exit code. Verify records observations only; changing active
routing still requires explicit apply, which rechecks its selected primaries.

Connection list/show and routing status expose `verification` observations with
an observation time and source. The per-combination states are `verified`,
`unsupported`, `unverified`, `unavailable`, and `stale`. An `unsupported`
observation reports `configured_limit` for an operator limit or `protocol_limit`
for an adapter limit such as Forti IPv6. A failed resource probe reports
`unavailable`. Authentication status is reported separately. Profile, group,
DNS, limits and probe changes invalidate the corresponding evidence. The existing `capabilities` list
continues to describe the last matching applied policy. An unselected connection
can have successful verification while its applied capability list is empty.

`authentication: traffic_verified` records successful VLESS traffic in the last
matching observation. Failed or stale observations leave authentication unknown;
no network error is treated as proof of expired credentials. This is not native
authentication management or continuous health monitoring.

DNS record types and resolver transport are separate requirements. AAAA can be
resolved through IPv4 DNS without enabling IPv6 data traffic. A TCP-only
connection can use a TCP DNS resolver even when clients send ordinary UDP DNS.
If its configured resolver requires a disabled UDP or IP-family capability,
protected lookups are blocked. The existing REFUSED policy for other DNS types
continues to apply.

## Apply, drift and recovery

Want Gates changes its prefixed inbounds, outbounds, DNS servers and routing
rules, plus the panel-owned DNS normalization described above.
The panel's API rule stays first. Managed VLESS policy then takes priority,
followed by a direct route for unmatched traffic from those inbounds. Other
inbounds and unrelated saved objects retain their settings and relative order.
Existing VLESS routing behavior changes under this shared policy, even though
the old objects remain saved.

Every update uses the administrative API and preserves `outboundTestUrl`.
Want Gates never edits the panel database or runtime files. It reads the panel
again before each write and rejects observed drift. This read/compare/write
sequence is not an atomic upstream transaction. Coordinate other panel writers
during apply and recovery. A change in the remaining race window cannot be
prevented by this API.

The service records each intended candidate durably before sending it. It
checks saved readback, runtime route selection and working traffic after apply.
An API acknowledgement or generated configuration alone is insufficient.
Repeated application of the same completed plan rechecks the observed result
without duplicating managed objects. Xray updates or restarts can interrupt
sessions.

After a technical failure, restoration is allowed only when fresh panel state
matches the recorded base or a known submitted candidate. Intervening edits
prevent restoration and leave `recovery_required`. A lost response is reconciled
through readback instead of repeating the update. After inspection, use:

```sh
wgates routing recover PLAN_ID
```

An incomplete apply blocks a new preview and changing panel credentials until
recovery. After a crash, `routing status` reports the retained journal and
`recovery_required: true`. Startup does not replay external writes. Preserve the
state directory when investigating failures.

Restoration keeps desired state unchanged. The previous configuration is called
verified only when its saved readback and retained runtime probes pass. The
first failed apply may restore the saved base without having prior traffic
proof; its result is `restored_runtime_unverified`. A restored older policy can
leave newly requested rules unapplied. Read desired and running revisions
before relying on them. A completed successful apply cannot be undone through
`recover`; create and review another desired configuration instead.

One network worker serializes panel operations and periodic healthchecks. Readiness, object reads and
routing status remain available; configuration writes are rejected while it
runs. Panel requests and explicit verification probes have five-second budgets.
Periodic checks use the group timeout for the whole connection attempt. The
operation has a 300-second budget; CLI network responses allow 330 seconds.
Shutdown retains uncertain work for recovery instead of retrying it.

Private files under `routing/` hold panel credentials, the latest plan,
submission journal, working snapshot and last observation. The directory is
0700 and JSON files are 0600, owned by the service account. Files are bounded at
128 MiB; panel responses at 16 MiB; encoded panel updates and total active
profile input at 10 MiB. Keep these files and `secrets/` together in offline
backups. Retained temporary files are never treated as active state.

## Local acceptance

GitHub Actions has only a manual trigger. Task checks run locally:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
```

macOS cannot establish Linux systemd or network-namespace behavior. Use a
disposable local Ubuntu 24.04 systemd environment, such as a task-owned Docker
Desktop container with a private cgroup namespace, IPv6 and namespace creation
available. Mount sources read-only, keep build output in the disposable
container, expose no host ports and do not mount the Docker socket. Install
Python 3, curl, iproute2, ping, tcpdump, systemd and the pinned Rust toolchain.
Fetch official 3x-ui 3.8.5 artifacts and verify their pinned SHA256 before use.
Do not run these root fixtures on a shared or production host:

```sh
sudo python3 tests/systemd_smoke.py target/release/wgates
sudo python3 tests/routing_smoke.py target/release/wgates /path/to/verified/panel-directory
```

The network fixture uses independent client, gateway, two VPN and resource
namespaces. It checks actual TCP/UDP over IPv4/IPv6, nested CIDRs, unmatched
direct, partial capability blocking, a stopped primary, source-address evidence,
real panel drift/failure/recovery, preservation, private files and restart.
It also checks independent connection verification, credential failures, explicit
TCP-only and IPv4-only limits, DNS transport requirements, domain-only groups, exact and suffix priority, sniffed names,
A/AAAA/CNAME, intercepted UDP/TCP DNS, missing and failed resolvers, primary DNS
context changes, DNS recovery and absence of direct or cross-group DNS leaks.
It uses RAW VLESS with test identities. Other transport/profile combinations
remain subject to individual connection verification. Each fixture removes its accounts, units, processes, files and namespaces.
Remove the task-owned container and its disposable data after testing; preserve
pre-existing resources. Linux/arm64 acceptance does not establish amd64 or a
corporate provider's live compatibility.

## Automatic group health and failover

A temporary DNS, connection, timeout, or gateway error while reading the
panel suspends healthchecks for 5, 15, 30 and then 60 seconds between retries.
Before resuming, Want Gates checks the panel identity, saved configuration
and routes in the running Xray. Configured traffic remains subject to its
existing admission rules while the panel is unavailable. An incompatible
panel, changed saved or running state, and an uncertain panel write require
operator reconciliation. Inspect `routing status` for the reason and the next
scheduled retry.

Saving a healthcheck changes desired state. Preview and explicit apply activate
it. A group without a healthcheck keeps manual primary selection. Ordered
fallbacks must be distinct members of the group and exclude its primary.
Clear references before moving or deleting a connection.

```sh
wgates group update GROUP_ID --fallbacks FIRST_RESERVE,SECOND_RESERVE
wgates group update GROUP_ID --healthcheck-file healthcheck.json
wgates routing preview
wgates routing apply PLAN_ID
wgates routing status
```

Example `healthcheck.json`:

```json
{
  "target": "https://health.corp.example/ready",
  "required_capabilities": ["tcp_ipv4", "udp_ipv4"],
  "expected_status": 200,
  "interval_seconds": 30,
  "timeout_seconds": 5,
  "failure_threshold": 3,
  "recovery_threshold": 5
}
```

The healthcheck file is bounded at 128 KiB, including JSON escaping.
The target accepts `tcp://host:port`, HTTP and HTTPS. TCP requires a nonzero
port and `expect_hex`, a nonempty expected response prefix. Optional `send_hex`
sends a request before reading. Both hex strings decode to at most 1024 bytes.
Only a matching resource response establishes health; a SOCKS CONNECT reply
does not. Use non-secret test messages because these fields are ordinary group
metadata. Silent TCP targets cannot supply affirmative proof in this mode.
HTTP uses GET and defaults to status 200. Targets have no credentials,
query or fragment. Redirects are disabled; response bodies are bounded at
64 KiB. HTTPS verifies the certificate chain, hostname and validity period.
An optional `ca_pem` contains additional public CA certificates, up to 64 KiB.
The supplied CA is tried first when present; an unknown issuer may try standard
public trust within the same deadline. Wrong names and expired certificates fail
without trying another trust store. Private keys and disabled TLS verification are rejected.

For a TCP echo resource, use this target configuration with the same interval
and capability settings:

```json
{"target":"tcp://health.corp.example:9000","send_hex":"50494e47","expect_hex":"504f4e47","required_capabilities":["tcp_ipv4"]}
```

This sends `PING` and requires a `PONG` prefix. A banner resource can omit
`send_hex`; for SSH, an expected `SSH-` prefix is `5353482d`.

`required_capabilities` is a nonempty set of the four existing combinations.
The chosen connection must satisfy the entire set. A group uses one connection
for both data and protected DNS; it does not divide protocols across reserves.
Other combinations remain subject to the connection's limits and admitted
traffic results. Explicit `connection verify` records stay separate and cannot
switch the group.

Every connection in an enabled group is checked through its own prepared route,
including members outside the fallback list. Only primary and listed reserves
are selection candidates. Initial apply checks capabilities and the target;
periodic checks repeat the target, required capability probes and needed DNS.
Hostname targets use that connection's numeric resolver through its own VPN.
They never use system DNS, another connection or a public fallback. Target
address families depend on the connection's allowed TCP capabilities, separately
from required group traffic. Checks try IPv4, then IPv6 when needed, within one
deadline. A successful target does not wait for an unused address family.
Protected domain routing additionally requires the group's DNS probe and its
resolver transport to pass; recovery admits both together.

Intervals range from 1 to 86400 seconds, timeout from 1 to 60 seconds and no
longer than the interval; thresholds range from 1 to 1000. Timeout covers the
whole periodic attempt, including DNS, SOCKS, TLS and response reads. One worker
serializes operations. Large or slow groups can delay later checks; status shows
overdue scheduling. Missed intervals do not create queued samples or increment
streaks. The service must run for automatic checks and switches to occur.

A new candidate can enter service after its first successful initial check.
Three consecutive failures exclude an admitted connection by default. Until
that threshold, status shows `suspect` and the previously admitted path remains.
After exclusion, five consecutive successes restore eligibility. The same
stabilization applies to primary and higher-priority reserves. Selection chooses
the first eligible candidate in order. No eligible candidate blocks protected
data and DNS; unmatched traffic stays direct. Timeouts and TLS/DNS/target errors
are distinct from configured capability limits. Failed VLESS access does not
prove an authentication cause.

Automatic updates reuse the submission journal, saved and runtime checks, and
guarded restoration. Observed drift or an uncertain update stops automatic
writes and exposes the error or recovery requirement. Inspect `routing status`;
recover a pending recorded operation where required, then preview and apply to
resume. Do not overwrite intervening panel edits. A new preview can become stale
if an automatic switch changes the panel before apply.

Monitoring uses retained applied configuration and profiles. An apply with
unchanged connection and healthcheck inputs preserves failure and recovery history,
including required traffic and DNS admission below the failure threshold.
Apply records fresh capability observations separately. Final saved and runtime
route checks still run; a second probe cannot bypass a pending failure threshold.
Recovery requires strict traffic verification of the restored policy.
Saving edits or removing desired objects does not silently change the active policy. Health
status identifies its running revision separately. Restart retains the applied
path and down history, resets streaks, marks old health unknown, and schedules
fresh checks. Startup does not replay an interrupted external update.

Use `--fallbacks -` to clear reserves. Pass JSON `null` through
`--healthcheck-file -` to disable monitoring, then preview and apply. Path
changes and Xray updates may interrupt existing sessions. These checks do not
establish native-client, corporate-provider, or production compatibility.
