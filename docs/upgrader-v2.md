# User-scoped signed updates

Keep a stable copy of `hbx` **outside** all managed directories. Use it
to run all commands below. This path is opt-in. Existing unmanaged
`hbx update --check` and manual GitHub checksum updates are unchanged.
A managed executable rejects legacy installation, including `--force`.

## Provision once, offline

Use a trusted installer to provision separate `~/.hbx/upgrader/cli`,
`~/.hbx/upgrader/daemon` and `~/.hbx/upgrader/agent` directories as needed. Each contains an existing
signed `hbx` (`hbx.exe` on Windows) and `enroll.json`. Use real directories
without symlink components, owner-only modes (0700 directory and image,
0600 data), and local storage. Windows requires private user ACLs on a
fixed NTFS volume. Do not use a shared installation, a privileged account
or a service manager that independently restarts the child.

`enroll.json` is an `upgrader.Enrollment` with an offline `root`, the
exact local `target`, a single HTTPS `origin` without path or credentials,
and the signed `initial` bundle for that installed image. Independently
verify the SHA-256 fingerprint of the **entire document** out of band.

```sh
hbx update --daemon --enroll-sha256 "$OFFLINE_FINGERPRINT"
hbx daemon --supervise --node "$NODE" --derp-map "$DERP_MAP"
```

The second command runs in the foreground and owns the child. The equivalent
launcher is `hbx update --daemon --watchdog -- --node "$NODE" --derp-map "$DERP_MAP"`.
Supply the normal private configuration and upstream file references.
This supports personal creator egress only. Migrate an unsupervised
daemon during a maintenance window. Never delete the enrollment marker
or ledger to circumvent recovery.

## Release format and use

Place the untrusted metadata bytes in the private `release.json` file.
See [the wire types](../internal/upgrader/manifest.go) and
[signing fixtures](../internal/upgrader/manifest_test.go).
Each envelope signs the ASCII string `hybridbox-update-v2`, one NUL byte,
then the exact UTF-8 JSON bytes of `signed`. Preserve whitespace inside
that value. Signatures and Ed25519 public keys are hex. Key IDs are
lowercase SHA-256 of raw public keys. Use independent root (at least two
signers), user, privileged (at least two signers) and security key sets.

A bundle carries sequential cross-signed `roots`, `targets` and `security`.
The security advisory binds the target payload hash, sequence and revocations.
Use `hybridbox`, `stable`, `user`, the actual role, GOOS and GOARCH, a
canonical v-prefixed SemVer, full 40-character lowercase Git revision,
state format 2 and one raw asset named `ROLE-OS-ARCH`. Build from a clean
Git checkout with VCS stamping. Serve the raw bytes under
`/sha256/HEX_DIGEST` at the pinned origin. Redirects are disabled. Configure
HTTPS_PROXY and NO_PROXY on the updater process. The default rate is
2 MiB/s per installation. Set `--bytes-per-second 0` to disable throttling.

```sh
hbx update --daemon
hbx update --daemon --force-active
hbx update --daemon --rollback
```

These are alternatives. `Draining` means the request is staged. Normal
cutover requires 30 uninterrupted seconds with no streams or handshakes.
Only the explicit force option disconnects streams early. Clients must
reconnect through the new creator session. No compute-host fallback is
enabled. The independent supervisor keeps admission closed during the
60-second trial, requires at least five consecutive accepted control
heartbeats and checks process identity and image. Its private pipe carries
local evidence of validated control replies, not server-signed receipts.

Inspect `ledger.json` for `state.journal.phase`. A lost trial or a rollback
request before commit allows one recovery of the sealed previous image.
Restart the stable supervisor after a crash. It reconciles the real files,
never extends the candidate deadline and requires five new heartbeats from
the restored daemon. `ManualRecovery` requires local inspection. Preserve
all slots and the ledger. A repair must advance the release sequence and
use a SemVer `>= Highest.Version` even after rollback. For example, if
`v1.3.0` failed and `v1.2.0` was restored, `v1.2.1` is still a downgrade.
The highest verified version remains the minimum for future releases.

For a separate CLI installation omit `--daemon` at enrollment, then use
`hbx update --v2`. Run `hbx update --watchdog` to recover an interrupted
CLI swap or clean a retired slot. CLI verification uses `hbx self-test`
and has no daemon heartbeat requirement. The Windows two-rename sequence
can briefly leave the target absent. Always use the stable launcher to
recover. Privileged installation, signing infrastructure, rollout scheduling
and OS service registration are outside this user-level protocol.

## Compute agent handover

Use a full macOS or Linux build. Enroll the `agent` target with scope
`user` and channel `stable`. Start the stable supervisor with the same
node configuration, helper, limits, environment and relay arguments that
the existing agent uses. Make the initial migration during a maintenance
window. Normal shutdown still runs storage cleanup.

```sh
hbx update --agent --enroll-sha256 "$OFFLINE_FINGERPRINT"
hbx agent --supervise --config "$NODE_CONFIG" "$@"
```

The equivalent launcher is
`hbx update --agent --watchdog --config "$NODE_CONFIG" -- "$@"`.
Run `hbx update --agent` separately to verify and stage the release.
Use `hbx update --agent --rollback` during an uncommitted trial to request
the single recovery. There is no forced agent cutover or root helper update.

Personal nodes default to `notify`. A project node explicitly delegated
with `--delegate-updates` or `HBX_DELEGATE_UPDATES=1` defaults to
`security-only`. This mode requires `"security_fix": true` inside the
security-signed advisory. Use `--update-mode` to set a local preference.
Neither `off` nor `notify` authorizes a background restart. Both automatic
modes reject prereleases, major transitions and minor transitions within v0.

The agent reports `waiting` while work, mount ownership, forwarding, VM
capacity or unflushed results prevent handover. Warm claims and replenishment
continue while the node is busy. Once user work clears, the agent pauses
new claims and builds, waits for existing ones and retires unclaimed blanks.
New work before the freeze resumes the pool. Maintenance traffic continues
throughout the 30 continuous idle seconds required before the freeze.

A final locked check precedes device-authenticated lease release. Control
also checks sandbox and operation records in the release transaction. Each
node has a 30-second cooldown between releases. The supervisor waits up to
45 seconds for the serving agent to exit cleanly. If it exits without a
release receipt, only the previous image can start. Lease-free legacy nodes
rely on the exclusive agent lock.

The candidate runs with business admission closed for the 60-second window.
A fresh process must complete two distinct report, command and event cycles.
For a leased node with transport, control sends a one-use signed challenge
over the live node connection and verifies the reply on the new epoch.
Each epoch allows up to three attempts with distinct challenges. Control
admits one probe per node and four overall. Throttled trials retry after a
second within the same deadline. The three-minute admission hold can expire
without preventing recovery. If release never arrived, the recovering agent
must first acquire a fresh lease and pass the same verification.
Recovery quarantines the failed image and repeats verification with a fresh
process and lease. A second failure requires local inspection.
