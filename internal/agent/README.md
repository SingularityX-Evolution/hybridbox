Node Agent
==========

`agent.Run(ctx, Config)` uses only the concrete Lima/VZ and Firecracker adapters.
Tests inject private runtime/SSH doubles into the reconciler; there is no runtime
simulation flag or production fallback.

Enrollment writes `node.json`, the pinned CA, a device key/certificate and the
control grant public key. `agent.LoadConfig(nodeJSON)` reads that flat private
client configuration. The agent rejects a human bearer token. A nonblocking
process lock prevents two agents from owning the same node state.

Example:

```sh
bin/hbx agent --config .hbx/node-a/node.json \
  --helper bin/linux-arm64/sbx-guest-helper \
  --environments .hbx/approved-environments.json \
  --runtime-state /private/tmp/hbx-a \
  --juicefs .cache/images/juicefs-1.3.1-linux-arm64.tar.gz \
  --secrets .hbx/node-secrets \
  --storage-endpoints .hbx/storage-endpoints.json \
  --relay-json .hbx/relay-region.json
```

Use a short, dedicated runtime state path because Lima and SSH reverse forwards
use Unix sockets. Keep this path stable across agent restarts. The agent adds
`mac`, `firecracker`, `links` and `storage` children. Runtime adapters reject
adoption of unowned directories. `--lima` selects an installed Lima 2.2.1 binary;
`--host-helper` selects the restricted Firecracker helper, invoked via `sudo -n`.
No system services or global packages are changed by the agent.

The environment file is an array of administrator-approved `Environment` JSON
objects. It contains an ID, native architecture, image path/HTTPS URL and pinned
SHA256, plus kernel path/SHA256 for Firecracker. Use absolute local paths. Incoming
sandbox fields must match this recipe exactly; the supplied helper path is ignored
and replaced with the canonical local `--helper` path. Changing a recipe requires
an explicit node configuration update and a new compatible sandbox definition.

Omit `--juicefs` for sandboxes without FUSE mounts. To enable the JuiceFS driver, pass the official JuiceFS **1.3.1 archive**.
Host and guest verify compiled archive SHA256 and ELF architecture before the
fixed helper installs it atomically. Installation and mount recovery happen once
per guest boot, followed by real FUSE health checks. A required mount failure makes
the sandbox not ready. Profiles can strengthen read-only policy. The agent does
not format a dataset automatically or infer company storage credentials.

The optional endpoint file is a JSON object keyed by storage profile ID:

```json
{"market": ["rediss://metadata.example:6379", "https://objects.example"]}
```

These exact administrator-approved DNS host/port pairs are pinned into per-guest
SSH reverse forwards. The control plane cannot add network destinations. Strict
remote metadata mounts without an approved endpoint fail closed; SQLite/local
storage needs no endpoint. Wildcards, credentialed URLs and literal IP endpoints
are rejected by the storage layer. Endpoint forwards remain alive while FUSE
unmounts and flushes. Shutdown attempts bounded cleanup and reports failures.
Stop sandboxes normally before retiring their agent to preserve orderly writes.

With no `--relay-json` or `--derp-map`, the agent explicitly runs in lifecycle-only
mode and advertises no transport address. VM lifecycle and storage operations
still work; exec, connect and links require a configured relay. Relay addresses
contain transport secrets and are never printed by the agent.

Control synchronization runs independently of serialized VM mutations. A private
`agent/journal.json` records intent before host changes and results before network
reporting. Replayed operations inspect the same owned VM ID first. Lost replies
and agent restarts cannot generate a different VM ID. Foreground exec is never
journaled or replayed. Observations retain control revision and generation.

The transport admits connections only when both current control state and local
guest/FUSE state are ready. Its authorization snapshot expires after 30 seconds;
revoked grants and links close active streams, and stale policy cancels in-flight
lifecycle work. Unrelated policy revisions do not invalidate every connection.
An unexpected guest boot is reported to control for generation reconciliation.

Member revocation also sets the server-managed `access_revoked` sandbox flag,
including when the member's VM runs on an administrator-owned node. Cached ready
state cannot override it. The agent unmounts journaled datasets and removes their
temporary credentials through the guest helper, then closes endpoint forwards.
It keeps the actual VM state visible: a running VM remains observed as running,
with access disabled. Cleanup failure is reported as `StorageCleanupIncomplete`;
forwards still close and subsequent reconciliations retry unmount. Administrator
stop/delete remains available, while restart and new connections are rejected.

A normal stop unmounts owned datasets and waits for normal runtime shutdown.
Force-stop is explicit and retains the runtime's unclean-shutdown marker. Compute
deletion first stops the VM normally and calls only `DeleteCompute`; the working
disk ID remains in the durable node journal and runtime ownership record.

Validation: `scripts/go test -race ./internal/agent ./cmd/hbx` covers reconciliation
with test doubles and real CLI/TLS/OIDC flows. It does not claim real VM, FUSE,
Firecracker/KVM or cross-node networking acceptance; those use the owned-resource
integration scripts and layered reports.
