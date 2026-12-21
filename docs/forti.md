# Forti connections

Forti uses openfortivpn in the [shared native runtime](openvpn.md). Each prepared
connection has its own network namespace, PPP interface, routes and Xray bridge.
Private mount views hide host PPP options and hooks, root home and runtime files.
The native client cannot change host DNS or the management route. Its route and
resolver writes are disabled; Want Gates installs the private PPP route.

## Prerequisites

Install the control service and optional helper using [OpenVPN operation](openvpn.md).
Forti requires Linux with systemd, IPv4 forwarding already enabled, `/dev/ppp`,
pppd 2.4.9 or 2.5.2, openfortivpn 1.21.x through 1.24.x, the Xray version for the
[supported panel pair](routing.md), iproute2, nftables
and the common native helper tools. Executables and their parents must be
controlled by root. OpenVPN itself is required only for OpenVPN connections.

The default client is `/usr/bin/openfortivpn`; pppd is `/usr/sbin/pppd`.
Native SAML requires openfortivpn 1.23 or newer; explicit `sni` requires 1.22
or newer. To use a separately installed client, replace both `ExecStart` and
`ExecStopPost` in a helper drop-in with the packaged commands plus
`--openfortivpn-bin /absolute/path/to/openfortivpn`. Install and validate that
client outside the private mount targets, including root's home, `/run` and
`/etc/ppp`. See [bootstrap](bootstrap.md#optional-native-protocols).

## Profiles and routing

```sh
wgates connection import --group GROUP_ID --name 'Office Forti' --protocol forti --file client.conf
wgates group update GROUP_ID --primary CONNECTION_ID --probe-file probes.json
wgates rule create --group GROUP_ID --destination corp.example
wgates routing preview
wgates routing apply PLAN_ID
wgates connection login CONNECTION_ID
```

Minimal profile:

```ini
host = vpn.example.net
port = 443
ca-file = company-ca.pem
```

The system trust store is used when `ca-file` is absent. Native certificate and
hostname validation remain enabled. `trusted-cert` accepts an explicit SHA-256
certificate fingerprint using openfortivpn's native trust semantics: it can
accept that exact certificate when ordinary validation fails. Confirm the
fingerprint through a trusted channel before importing it. Use a DNS name for
native CA and hostname checks. The supported openfortivpn versions check DNS
names in the certificate. An IPv4 gateway address requires a verified
`trusted-cert` fingerprint.

Supported options are `host`, `port`, `realm`, `trusted-cert`, `sni`, `min-tls`
(1.2 or 1.3), `otp-prompt`, `otp-delay` (0 through 60), and `no-ftm-push`.
If the client build rejects the configured minimum TLS version, login stops
before sending credentials. The `otp-prompt` must distinguish the challenge from
native log output. For example, `Input` is valid and `INFO`, `INFO:` and
`INFO: Access code` are rejected. The helper forces native route and DNS changes off
even when the imported profile enables them. `persistent` must be zero. `ca-file`, `user-cert` and `user-key` package relative PEM assets
with the same path and 1 MiB limits as OpenVPN. A client certificate and key
must appear together. Stdin accepts canonical JSON with `protocol: "forti"`,
`options` pairs and inline PEM assets.

Credentials in profiles, hooks, plugins, external credential files, PKCS#11,
pinentry, arbitrary PPP configuration and unsafe TLS options are rejected.
Endpoint bootstrap uses an exact hosts-file entry or an absolute DNS query
without search suffixes, then pins the resulting IPv4 addresses privately.
The endpoint cannot fall under a protected domain in any group.

An explicit `--dns` overrides the first supported IPv4 server DNS. The selected
resolver is reached through the connection; failure never selects a public
resolver or a hosts-file answer. Target probes and group healthchecks use the
same bridge as VLESS traffic. Successful authentication alone grants no access.
TCP and UDP over IPv4 require separate successful probes. IPv6 is unsupported
and blocked, even if the connection's configured capability limit includes it.
See [routing](routing.md) for fallback, admission and recovery.

## Scoped routing with hosts

Use a routing scope to add Forti domain routes to selected VLESS inbounds.
The panel API and leading blocking rules take precedence. Traffic outside the
scope follows the panel routing policy. The scope selects the groups included
in the applied Want Gates policy.

Upload a UTF-8 hosts file with one IPv4 address and one or more names per line.
Add a domain rule for each name, configure an HTTP or HTTPS healthcheck on a
covered name with required capability `tcp_ipv4`, and select the scope.

```sh
wgates group update GROUP_ID --hosts-file hosts --healthcheck-file health.json
wgates rule create --group GROUP_ID --destination app.example.net
wgates routing scope --file scope.json
wgates routing preview
```

Set `scope.json` to an object such as
`{"ingress_tags":["work-tag"],"group_ids":["GROUP_ID"]}`. Use the 3x-ui inbound
tag. Apply the reviewed plan, then authenticate as described below. Automatic
healthchecks admit the path after successful authentication and resource checks.

Clients send the destination name in VLESS. The native bridge resolves exact
hosts entries to their configured IPv4 addresses. For other names under covered
suffixes, it uses the Forti resolver, when available. It blocks unresolved
destinations. Ordinary client DNS and connections to bare IPs follow the panel
policy. The group hosts file is separate from the gateway's system hosts file.

## Authentication

Use `connection login CONNECTION_ID` to obtain the current `challenge_id` and
supported methods. Submit private JSON with `--file PATH` or `--file -`.
No password or OTP appears in command arguments. Ordinary status omits prompts,
challenge IDs, tokens and browser URLs.

```json
{"challenge_id":"CURRENT_ID","username":"USER","password":"PASSWORD"}
```

A client certificate may accompany account login. For certificate-only login,
use `method: "certificate"`. Add `private_key_password` for an encrypted PEM key,
including when using SSO. Native passphrase input is limited to 31 bytes and
cannot preserve leading or trailing whitespace. Native username/password limits
are 64/256 bytes. Protect profile exports and input files yourself.

OTP tokeninfo and supported HTTP 401 form prompts return a new text challenge:

```json
{"challenge_id":"CURRENT_ID","response":"ONE_TIME_RESPONSE"}
```

Push approval remains pending while the operator approves it externally.
Cookie SSO accepts the native cookie value over private stdin:

```json
{"challenge_id":"CURRENT_ID","method":"cookie","cookie":"SVPNCOOKIE=SESSION_VALUE"}
```

Native SAML starts with `method: "saml"`. Its web action returns an HTTPS `url`
and `ssh_forward.remote_socket` containing the VPS relay's Unix socket path.
Start the SSH forward from the computer where you will open the URL.

```sh
ssh -N -L 127.0.0.1:8020:REMOTE_SOCKET VPS_ALIAS
```

Replace `REMOTE_SOCKET` with the returned path. Local port 8020 must be free.
Use a VPS SSH account that can access the `wgates` control socket. OpenSSH
must allow local TCP and Unix socket forwarding for that account. Complete the
browser step within 50 seconds. The relay closes when openfortivpn accepts
the callback, when the deadline expires, or
when you log out. Once the callback is accepted, the VPN has up to five minutes
to start. Stop the SSH forward afterward. An expired flow requires a fresh login.
Cookie SSO remains available on clients without native SAML. Vendor-specific
flows outside these native methods are unsupported.

`--remember` saves account/key credentials in root-owned plaintext files
after the Forti tunnel authenticates. SSO input and OTP stay transient.
Restart closes admission and can reuse saved credentials. A fresh login
request after rejection lets you enter replacement credentials. If a PPP
process is still exiting, retry restart once it stops. Resource verification
runs again for the new session. Logout removes the connection's resources.
`connection forget-auth` deletes saved credentials without revoking an already
established session. Unknown cleanup resources remain available for inspection.

## Automatic recovery

An applied group healthcheck can reconnect a Forti tunnel that lost its PPP
session if the connection has saved credentials. Attempts wait at least 10,
30 and 90 seconds and run on the healthcheck schedule. A target probe failure
with an established tunnel affects group selection. Tunnel recovery starts
after a confirmed disconnect.

The native runtime retains the retry budget for the prepared generation across
service restarts. Certificate failures, credential rejection, expired or
interactive authentication, logout and exhausted attempts require operator
action. Inspect the reason and next retry in `connection show` or
`routing status`. Explicit login or restart starts a new recovery budget.
A recovered session needs fresh resource and DNS verification and the group's
configured success threshold before it can serve protected traffic.

## Local acceptance

On a disposable Linux systemd host with openfortivpn 1.24.1 installed at
`/opt/forti-1.24.1/bin/openfortivpn` and legacy 1.21.0 at `/usr/bin/openfortivpn`:

```sh
sudo python3 tests/forti_smoke.py target/release/wgates /path/to/x-ui
sudo python3 tests/forti_smoke.py target/release/wgates /path/to/x-ui --legacy-client
```

On Ubuntu 26.04, run the same checks with the packaged clients:

```sh
sudo WGATES_TEST_FORTI_BIN=/usr/bin/openfortivpn python3 tests/forti_smoke.py target/release/wgates /path/to/x-ui --scoped-recovery
```

The stand runs real openfortivpn and pppd against a controlled TLS/PPP
peer. It tests authentication, company DNS, overlapping networks, VLESS TCP/UDP,
resource failures and same-group fallback. Native SAML uses a real SSH forward.
The fixture owns and removes its namespaces, services and synthetic credentials.
Run it only on a disposable host. These checks establish controlled Linux
aarch64 behavior, not corporate identity-provider compatibility.
