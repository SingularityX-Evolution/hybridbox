sbx-relay
=========

`sbx-relay` runs either a loopback development relay or an authenticated
TLS-edge DERP backend with optional rate-limited, anti-amplification UDP STUN.

Local development relay
-----------------------

Build `./cmd/sbx-relay`, then run:

```sh
sbx-relay --http 127.0.0.1:0 --stun 127.0.0.1:0 --region /private/tmp/sbx-region.json
```

The command creates real loopback DERP and STUN listeners. The HTTP endpoint uses
an ephemeral TLS certificate; its region is marked for local test trust. Both
addresses must name the same explicit loopback IP. `--region` writes public region
metadata atomically. Pass that region to the node transport; tailcat embeds it in
its connection address, so clients need no public relay. SIGINT/SIGTERM closes the
listeners and existing relay connections.

Authenticated edge relay
------------------------

Provide `--public-host`, `--key-file`, `--control-url`, and `--control-ca` to
run in authenticated edge mode behind a TLS-terminating reverse proxy:

```sh
sbx-relay \
  --http 127.0.0.1:9444 \
  --public-host relay.example.com \
  --public-port 9443 \
  --key-file /var/lib/sbx-relay/relay.key \
  --control-url https://control.example.com \
  --control-ca /etc/sbx-relay/control-ca.pem \
  --stun 0.0.0.0:3478 \
  --public-stun-port 3478 \
  --stun-max-pps 20 \
  --stun-burst 40 \
  --region /var/lib/sbx-relay/region.json
```

Edge security and fallback behavior:

- **Fail-closed DERP admission**: `/derp` validates every peer key against the
  pinned controller `/v1/relay-admission` endpoint with fail-open disabled and
  never sets `InsecureForTests`.
- **Explicit STUN opt-in**: UDP STUN is only bound when `--stun` is provided and
  `--disable-stun` is false. Without `--stun` (or with `--disable-stun`), no UDP
  socket is opened and the published region advertises `STUNPort: -1`.
- **Zero-amplification & rate-limited STUN**: The edge STUN listener accepts only
  valid RFC 5389 Tailscale Binding Requests (20-byte header, magic cookie
  `0x2112A442`, strict length bounds, software/fingerprint verification), drops
  malformed/oversized datagrams with no reply, enforces uniform dual-stack
  (IPv4 and IPv6) zero amplification (`len(response) <= len(request)`), and
  enforces per-source-IP token buckets (`--stun-max-pps`, `--stun-burst`) plus
  global PPS, concurrency, and bounded LRU/TTL tracking.
- **Per-connection DERP usage accounting**: When a `RelayUsageSink` is attached,
  both HTTP DERP upgrade and WebSocket upgrade connections are metered at the
  authenticated DERP boundary only after each connection's own handshake and
  `/verify` admission succeed, delivering reports asynchronously with fixed
  `ReportID` retries and bounded shutdown drain.
- **Separate public STUN host**: When `--public-stun-host` differs from
  `--public-host`, the generated region publishes the primary DERP node alongside
  a `STUNOnly` node for the STUN host.
- **DERP fallback and STUN scope**: Disabling STUN (`--disable-stun` or omitting
  `--stun`) disables STUN-assisted NAT traversal (`STUNPort: -1`) and does not
  claim to block local-candidate direct UDP on the same LAN. Strict per-instance
  `ForceDERPOnly` fails closed on `tailcat@v0.7.0`, while UDP-blocked or
  STUN-unreachable paths automatically fall back over the authenticated `/derp`
  relay without dropping sessions.
