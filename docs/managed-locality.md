# Managed locality relay for Linux and macOS

Use a dedicated project egress-only node with compute quota zero. Enroll it
over mTLS and add its ID to the control-plane managed relay allowlist. The
ordinary DERP command and its identity remain independent. A locality relay
must run as a different service with its own credentials and peer key.

An owner creates an egress profile by submitting only a logical_id such as
`loc-stage` to `POST /v1/egress/profiles`. Use the returned profile ID and
the managed node ID in the immutable locality profile. Existing URL validation
still applies to ordinary profiles. Logical material is scoped to the project,
owner, relay lease, sandbox and current grant. Only an operator can map the
opaque name to a listener. A local-only instance refuses ordinary profiles.

```sh
sbx-relay locality \
  --node-config "$NODE_CONFIG" --derp-map "$DERP_MAP" \
  --deny-hosts "$PROTECTED_NAMES_AND_ADDRESSES" \
  --locality-local-upstream "loc-stage=$LOOPBACK_CONNECT_LISTENER" \
  --locality-anchor-file "$ANCHOR" --locality-probe-file "$PROOF"
```

Use absolute, private paths and a dedicated listener on the canonical IPv4
loopback address with an unprivileged port. Limit host access to the local
gateway and ensure it has a single approved path without direct fallback.
The denial list must include protected service addresses as well as names.
The client sends only checked public IPv4 targets to CONNECT. DNS uses an
authenticated HTTPS resolver with an IP certificate and the standard
`/dns-query` path over the same listener. Private or mixed answers fail.

The administrator provisions a JSON anchor with endpoint (the opaque ID),
pinned_exit_ip and doh_ip. Both IPs must be public IPv4 literals. The relay
loads this anchor once at startup. Never update it from a live observation.
Rotate only after draining and independent validation.

A trusted publisher independently verifies the egress and remote DNS and
publishes JSON by atomic rename. It must use an authenticated generation
assignment and remove the proof upon failure. Use a dedicated proof per
active endpoint and generation. This first version supports one active
generation per relay process. The fields are

- country, endpoint, generation, doh_ok and exit_ip
- observed_unix_ms at probe start and expires_unix_ms at most 650 ms later

Both files must be single-link regular files smaller than 4096 bytes, owned
by root or the service identity, with at most group read permission. Use a
protected parent directory and a read-only mount in the relay. The proof
cannot be a symlink or FIFO. Linux requires openat2. On macOS, use a
canonical path without symlink components. The relay opens each directory
without following links and checks the file identity before and after open.
The parent must be owned by root or the service user and must disallow group
and other writes. A missing,
expired or mismatched proof prevents admission and cancels existing streams.
A supervisor liveness policy is still needed for a frozen relay process.

Rollback by draining workloads and stopping the separate locality service.
Keep admissions disabled until the trusted publisher and relay have been
revalidated. No SQL schema migration is required.
