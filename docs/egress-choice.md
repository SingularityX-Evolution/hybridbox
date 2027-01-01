# Sandbox egress and managed relay operations

New creates, including snapshot restores, require an explicit network choice. The control default is `--egress-choice enforce`. The temporary compatibility setting `warn` emits a Warning header and an audit event for legacy clients. Existing records and compute agent defaults stay intact. Schema version remains 3.

## Publish the relay map

For a single public DERP node, set `public_derp_host` in the web gateway JSON to the exact lowercase public DNS name in the signed primary release. Verify that all DNS answers are public and owned by your deployment. Restart only the web gateway. Existing configurations leave this endpoint disabled. No reverse proxy change is required where the gateway already serves onboarding.

```sh
export DERP_MAP="$PUBLIC_ORIGIN/api/node-onboarding/derpmap.json"
curl -fsS "$DERP_MAP" | jq -e '.Regions | length == 1'
```

The endpoint exposes only the public relay name, numeric region and ports with generated labels. Pin the gateway and relay names in the managed service hosts file, allow HTTPS to the gateway and allow TCP to the advertised DERP port. Keep UDP blocked on the managed relay.

## Choose an exit

Creator sessions on `/v1/egress/session` require HTTPS at the control server
(`r.TLS != nil`) and HTTP/1.1 `Upgrade: websocket`. Use TLS passthrough or
re-encrypt the backend connection and forward the WebSocket upgrade headers.
The daemon waits 2 seconds after each ACK before sending the next keepalive.
The session expires after 12 seconds without renewal. Since v0.3.4 the
ordinary 30-second HTTP request deadline no longer cuts off healthy streams.

```sh
hbx daemon --node laptop --name 'My laptop' --derp-map "$DERP_MAP"
# From a second terminal, with an approved environment on the compute node
hbx egress nodes --json
hbx create web --node "$COMPUTE" --egress creator --egress-node laptop
hbx create build --node "$COMPUTE" --egress offline
hbx create restored --node "$COMPUTE" --egress offline --from-snapshot "$SNAPSHOT"
hbx create proxied --node "$COMPUTE" --egress clash --egress-node "$RELAY" --clash-file "$PRIVATE_FILE"
hbx create reuse --node "$COMPUTE" --egress relay --egress-node "$RELAY" --egress-profile "$PROFILE"
```

Use an explicit registered daemon ID while it is disconnected. Auto selection requires exactly one connected candidate. A daemon disconnect closes active flows and prevents new grants. The VM can still start. The daemon must advertise `proxy_public_web`. Upgrade control first, then agents, daemons and clients. Deploy console.py and its web assets together.

The console accepts a single proxy URL via a password input. CLI files must be private (0600 on Unix) and hold one http, https, socks5 or socks5h URL with an explicit port. Use HTTPS for password authentication. HTTP Basic and SOCKS5 passwords travel in cleartext to the proxy. Managed relays currently reject these credentials unless control enables `--allow-insecure-proxy-auth`. For a local proxy use `hbx daemon --upstream-file "$PRIVATE_FILE"` along with the usual daemon flags. A local loopback endpoint cannot be used by a managed relay.

The MCP tool `hybridbox_create_sandbox` requires `egress`. Use `offline`, `creator` with `egress_node_id`, or `relay` with both `egress_node_id` and a sealed `egress_profile_id`. Keep proxy URLs out of tool arguments.

The API takes `network_policy.egress_mode` of creator, relay, disabled or host. Creator and relay require `egress_node_id` and use `proxy_public_web: true` for public TCP 80/443. Relay also requires `egress_profile_id`. POST /v1/egress/profiles takes one JSON field named url and returns only id, kind and host_fingerprint. Reuse the same Idempotency-Key for retries. A changed URL with the same key is refused. Never pass URLs in command arguments. The upstream resolver must enforce destination ACLs after DNS resolution.

Only a project owner in `--allow-node-public-egress-projects` can select `--egress host`, and only on agents advertising the configured host proxy. This exception grants no new host route. Leave the whitelist empty by default. Legacy instances keep their policy indefinitely. For a separately approved migration, after both desired and observed state are stopped, run `hbx egress set NAME --creator laptop`. This advances generation and revision. Never migrate a running VM.

## Keep a creator online

`hbx node connect` enrolls compute capacity. Run `hbx daemon` on the machine that owns the exit, with the same node ID and project that the sandbox uses. Check `hbx egress nodes` for that specific device.

For unattended operation, use `hbx login --offline-access` if the provider supports refresh tokens. This opts into storing a refresh token in the private login configuration. After a 401 the daemon stops serving, backs off and checks for a replacement login or a verified refresh. Without offline access, renew the login with `hbx login` under the same account and project. Revoked access still blocks traffic.

The [macOS LaunchAgent](../deploy/launchd/sh.hybridbox.daemon.plist) and [systemd user unit](../deploy/systemd/hbx-daemon.service) are examples. Replace the binary and private file paths, example origin and node ID before use. Both restart after failure with a ten-second delay. A proxy referenced by `--upstream-file` has its own lifecycle. The subscription mode below supervises its own child.

For a failed HTTP request or CONNECT, inspect `X-HBX-Egress-Error`. A 503 indicates an offline or unreachable daemon, a 403 indicates a policy denial and a 502 indicates an upstream failure. Check the configured upstream on the creator for a 502. The compute node never takes over an unavailable creator route.

## Subscription on the creator

Install mihomo independently. Obtain its SHA256 from a trusted release channel. Root (EUID 0) is refused. Run as an unprivileged user with a dedicated account and restricted resources. Linux requires a user systemd manager with memory and task controllers. macOS requires sandbox-exec and uses a Go memory target. Windows supports direct proxy files only.

```sh
hbx daemon --node laptop --name Laptop --derp-map "$DERP_MAP" \
  --deny-hosts "$CONSOLE_HOST,$DERP_HOST" \
  --clash-subscription-file "$SUBSCRIPTION_FILE" \
  --mihomo "$MIHOMO_ABSOLUTE_PATH" --mihomo-sha256 "$TRUSTED_SHA256"
```

The private file holds one HTTPS subscription link. The fetch allows only port 443, up to three redirects and at most 2 MiB. Both attempts share a total budget of 30 seconds, with a 10-second TLS handshake timeout and a 15-second response header timeout. Placeholder and prohibited nodes are skipped. Only the first validated TCP node is selected (HTTP, SOCKS5, SS, Trojan, VMess or VLESS with basic settings). Providers, plugins, custom transports and rules are never imported. A new authenticated loopback mixed port and an explicit GLOBAL group restrict the generated configuration to the selected pinned IP. A graceful parent shutdown stops the daemon and its managed proxy cleanly. An unexpected `mihomo` exit fails closed. Verify the installed version honors the group and authentication before use.

## Firecracker and Mac VZ locality profiles

Project owners can register an immutable `LocalityProfile` with
`POST /v1/locality-profiles`. Supply `id`, `project`, a positive `version`,
the owner's `egress_profile_id`, a managed `egress_node_id`, and a matching
`country`, `locale` and IANA `timezone` (for example `GB`, `en_GB.UTF-8`
and `Europe/London`). Set `ipv6_deny` to `true` and `dns_mode` to `remote-doh`.
Pass the full registered object as `network_policy.locality` alongside the
same relay and profile IDs, `egress_mode: "relay"` and `proxy_public_web: true`.

The managed exit must supply a trusted `LocalityProbe` to advertise
`locality_v1`. The stock daemon has no default probe. Each proof must match
the approved HTTPS IPv4 endpoint, grant generation, country and remote DNS
policy. A missing, late or mismatched proof closes the stream. Locality
requires an isolated cold boot and blocks migration to creator egress even
when the sandbox has no volume.

On first use of a new BDS volume, control binds the profile, machine ID and
hostname to the volume. Omit `capsule` from create requests. Reuse the same
profile on subsequent starts. The guest checks its boot files before reporting
ready. See [Ubuntu image preparation](../images/README.md#ubuntu-locale-files-for-firecracker).

Mac VZ requires an Ubuntu guest with Python 3, the selected zoneinfo file
and IPv6 sysctl support. The isolated Lima template provisions a fresh boot
disk, disables IPv6 on existing and future interfaces, and keeps the managed
workspace on the native VZ disk. Cold starts verify the pinned files and
refuse modified identities. See [managed locality](managed-locality.md) for
the dedicated relay on Linux or macOS.

## Dedicated managed relay

1. Enroll a **new, empty** project device using the normal owner-approved node pairing process. Do not use a compute host. Keep its compute agent disabled, allow its lease to expire, and retain the private node.json and mTLS files under the service account. Never copy credentials to compute. Configure control with the existing snapshot storage and `--snapshot-kek-path` and add the device ID to `--managed-relays`. Only approved project node certificates can register this role. First registration refuses nodes with sandbox history.
2. Use a dedicated Linux UID without capabilities. Resolve every proxy endpoint, verify all answers are public, and exclude local interfaces, infrastructure, management ports and metadata. With DNS blocked, pin every name in --deny-hosts, the control host, DERP map and all DERP nodes, and approved proxy names in /etc/hosts. A missing protected name prevents per-flow validation. Replace documentation addresses, ports and UID in [the nft template](../deploy/egress-relay.nft.example). Include only the control endpoint, DERP map and DERP hosts, and approved proxy tuples. Keep this set synchronized with `--relay-endpoints`, which takes only numeric proxy IP:port tuples. New proxy endpoints require administrator approval and firewall provisioning. Profile and sandbox creation can succeed for an unapproved endpoint, but every flow will fail until its IP and port are allowed in both lists. Never permit general TCP, DNS or UDP access. Load before starting the service and persist through the host firewall manager.
3. On the dedicated relay, after reviewing the site-specific rules, run the following. Use a service manager that restarts after lease expiry. Monitor device certificate renewal separately.

```sh
sudo nft -c -f /etc/hbx/relay.nft
sudo nft -f /etc/hbx/relay.nft
sudo nft list table inet hbx_egress_relay
hbx --config "$DEVICE_CONFIG" daemon --managed --node "$RELAY" \
  --derp-map "$DERP_MAP" --deny-hosts "$CONSOLE_HOST,$DERP_HOST" \
  --relay-endpoints "$APPROVED_PROXY_TUPLES"
```

Profiles are envelope-encrypted in objects. Back up all KEK versions with the existing recovery process. A relay fetches material per flow over node mTLS with lease proof and an active project, sandbox, generation and grant binding. Owned key and credential byte buffers are cleared after use. Go runtime, JSON and TLS copies cannot be guaranteed to be erased. Disable body capture, core dumps and swap for these services. Missing keys, expired grants, failed validation and denied upstream connections close the flow.

## Native acceptance on isolated temporary sandboxes

Use only the new names below on each approved Firecracker node. Check capacity first. Do not change forwarding, restart existing services, or clear shared firewall tables.

```sh
sysctl -n net.ipv4.ip_forward       # on the compute host, expect 0 before and after
hbx create "$NEW_CREATOR" --node "$COMPUTE" --egress creator --egress-node "$TEST_DAEMON"
hbx create "$NEW_RELAY" --node "$COMPUTE" --egress clash --egress-node "$RELAY" --clash-file "$PRIVATE_FILE"
for box in "$NEW_CREATOR" "$NEW_RELAY"; do
  hbx exec "$box" -- curl -fsS --max-time 10 https://ifconfig.me/ip
  hbx exec "$box" -- env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY curl -fsS --max-time 10 https://ifconfig.me/ip
  hbx exec "$box" -- curl -fsS --proxy socks5h://127.0.0.1:3128 https://ifconfig.me/ip
  hbx exec "$box" -- curl --noproxy '*' --max-time 3 https://1.1.1.1
  hbx exec "$box" -- git ls-remote https://github.com/git/git.git HEAD
done
# Compute host, only for the new VM's helper namespace and table
sudo ip netns exec "$NEW_NETNS" nft list ruleset
sudo nft list table inet "sbx_$NEW_TABLE_SUFFIX"
```

All three proxy calls must return the independently measured creator or upstream exit IP. Direct access must fail. Expect a management SSH rule and no masquerade in either table. For the cutoff test, start a continuous download from a controlled HTTPS test endpoint via the new sandbox. Record timestamps with synchronized clocks at the client and test daemon. Stop only this dedicated test daemon, then repeat by revoking the test grant. Require the active connection to close within one second and new requests to fail. Repeat with the test relay upstream disconnected and check egress counters. Delete only the new temporary sandboxes after recording evidence. Transparent interception and UDP are out of scope.
