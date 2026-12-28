# User-scoped signed updates

Keep a stable copy of `hbx` **outside** both managed directories. Use it
to run all commands below. This path is opt-in. Existing unmanaged
`hbx update --check` and manual GitHub checksum updates are unchanged.
A managed executable rejects legacy installation, including `--force`.

## Provision once, offline

Use a trusted installer to provision separate `~/.hbx/upgrader/cli` and
`~/.hbx/upgrader/daemon` directories as needed. Each contains an existing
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
