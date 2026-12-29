# Typed FUSE storage plugins

## Hybridbox FUSE Adapter Protocol v1

The guest needs a **Linux ELF64 adapter** for `linux/amd64` or `linux/arm64`
at `/usr/local/bin/hbx-fuse-<driver>`. Each adapter must implement **Hybridbox
FUSE Adapter Protocol v1**. A raw upstream CLI may expect positional secrets,
a different option syntax, a foreground process or a separate connection step.
Renaming it cannot provide this contract. No upstream version is certified by
the ELF or digest checks. Pin and test the wrapper and backend versions together.

The following vectors start after argv[0]. Each token is one argument. Brackets
mark optional groups, parentheses mark alternatives, `F` is a distinct private
file path, and `T` is the absolute target. No shell parses these vectors.

```text
layerfs
mount --store NAME --dsn-file F [--branch BRANCH] [--endpoint ORIGIN] [--bucket BUCKET]
      [--access-key-file F --secret-key-file F] [--read-only] T

juicefs
mount --volume NAME --meta-url-file F [--storage TYPE] [--endpoint ORIGIN] [--bucket BUCKET]
      [--access-key-file F --secret-key-file F] [--read-only] T

sshfs
mount --host HOST --port PORT --user USER --remote-path PATH --strict-host-key-checking=yes
      --identity-file F (--known-hosts-file F | --host-key-fingerprint FP) [--read-only] T

ossfs
mount --endpoint ORIGIN --bucket BUCKET [--region REGION] [--prefix PREFIX] [--use-path-style]
      --access-key-id-file F --secret-access-key-file F [--read-only] T
```

A thin wrapper should perform these steps.

1. Parse an exact option list. Open and consume every `--*-file` before
   launcher exit. Prefer a library API or an anonymous descriptor for private
   input. For path-only clients, use private, short-lived files on a
   memory-backed runtime. Never forward secret values into child argv,
   environment, logs, persistent configuration, caches or disk. Retain no dependency on the temporary
   working directory, `HOME` or the original credential paths.
2. Start one identifiable daemon, change its working directory, detach
   standard streams and keep it alive independently of the launcher. Preserve
   TLS names and SSH host verification. Use the scoped system resolver.
   Implement read-only policy in the backend and set the kernel `ro` flag.
3. Wait for a live `fuse.<subtype>` entry in `/proc/self/mountinfo` and
   verify access as `sbx`. Configure ownership and FUSE access accordingly.
   The workload needs read and search access, plus writes on writable mounts.
   The helper checks the kernel flag and runs access predicates as `sbx`.
   Operators should also create, read and remove a scratch file as `sbx`
   on a test volume, then confirm writes fail on its read-only mount.
4. Exit `0` only after readiness. Every nonzero exit or signal means failure.
   Stop the daemon on unmount and handle service termination. Forwarded
   adapters run under a transient systemd `Type=forking` service with a
   45-second start timeout. The helper publishes the verified private mount
   into the main guest namespace and checks it there before replying.

## Scope and packaging

FUSE storage plugins are optional, user-configured data-plane components. They
are separate from the node's core installation artifacts and from the default
block-device stack. A node does not download a plugin in response to an API
request. An administrator stages an executable for the node's guest architecture
at:

```
~/.hbx-node/plugins/bin/<driver>
```

`--storage-plugin-dir` can select another administrator-owned directory. Each
plugin must be a regular, executable, non-symlink file and must not be group- or
world-writable. The node verifies the Linux ELF architecture and SHA-256 digest,
then installs it on demand at the fixed guest path
`/usr/local/bin/hbx-fuse-<driver>`. The guest verifies the installed digest
before mounting. Installation checks the descriptor against the original
file identity, rejects links, and verifies guest `root:root` mode `0755`
after atomic replacement. Verify the publisher and release hash separately
before staging. Unknown driver names fail closed.

### Build the optional reference adapters

From a trusted checkout with Python 3 and the repository Go toolchain, run:

```sh
python3 scripts/build_fuse_adapters.py --arch amd64 --output-dir ~/.hbx-node/plugins/bin
```

Select `arm64` for an arm64 **guest**. Use a separate directory per
architecture. The helper builds one static Linux ELF64 executable without
cgo. It creates four regular hard links named `hbx-fuse-layerfs`,
`hbx-fuse-juicefs`, `hbx-fuse-sshfs` and `hbx-fuse-ossfs`, plus the four
bare driver names the node reads. Only the prefixed names dispatch in the
guest. Keep the directory off PATH. Inspect existing files before using
`--replace` to upgrade regular files. Symlink destinations are refused.
These binaries are outside the core release and onboarding bundles.

Install and pin the **backend** separately in the guest. Use a trusted
system executable directory and a memory-backed `/run`. The launcher
uses a fresh session with null standard streams, working directory `/`
and only a fixed PATH, HOME and locale. Backends must stay in the foreground,
consume files during startup, expose a FUSE subtype and exit on unmount.
All receive `-o allow_other` and read-only mounts also receive `-o ro`.
Ensure the mounted permissions allow the intended workload access.

| Backend | Required guest interface |
| --- | --- |
| `layerfs`, `juicefs` | Supply file-aware foreground builds. They must accept the corresponding vector above with `--foreground` immediately after `mount` and the FUSE options immediately before T. Private inputs are raw bytes in separate files. Honor `--read-only` in the client too. |
| `sshfs` | Use SSHFS with OpenSSH, foreground `-f`, port `-p` and config `-F`. Use a known-hosts file or an independently verified SHA-256 pin (OpenSSH or hex). For a pin, install `ssh-keyscan`. Only the matching key is trusted. Strict batch verification uses one identity, no agent, no global host keys and no forwarding. |
| `ossfs` | Use a 1.x-compatible foreground client with `bucket[:/prefix]`, `url` and `passwd_file` (one `bucket:id:key` line). Use colon-free and whitespace-free keys. A region selects `sigv4` and `region`. Path style requires `use_path_request_style` support. |

The build helper supplies no backend patches. A LayerFS workspace CLI
without foreground read-only mounts or a [JuiceFS client](https://github.com/juicedata/juicefs/blob/main/cmd/mount.go)
requiring a positional metadata URL is incompatible. There is no fallback
that places a URL or key in argv. Check the installed pair on a disposable
volume before enabling a profile.

The reference launcher checks mountinfo and runs access tests as `sbx`
within a 35-second startup budget. It overwrites, truncates and removes
its private copies on success and failure. The calling helper removes the
original files. Protocol v1 defines success versus failure only. This
implementation uses 0 for ready, 1 for backend or readiness failure
(including an OpenSSH refusal), 2 for invalid input, 3 for a missing
backend or key scanner and 4 for failed pinned-key verification. The guest
withholds backend diagnostics and handles rollback.

### Guest privilege boundary and upgrade order

Default image recipes grant `sbx` passwordless sudo. The microVM is the
isolation boundary. Private files and suppressed output reduce accidental
disclosure inside it. They cannot hide credentials from a workload able to
become guest root. Verify effective policy on the actual booted image.

For a custom image with restricted sudo, these are the two typed storage
command entries for the management account. The anchored argument expression
requires a sudoers version with regular-expression support. The empty quoted
argument permits only the no-argument helper, whose request arrives on stdin.

```sudoers
sbx ALL=(root) NOPASSWD: /usr/local/bin/sbx-guest-helper ^install-storage-plugin (layerfs|juicefs|sshfs|ossfs)$
sbx ALL=(root) NOPASSWD: /usr/local/bin/sbx-guest-helper ""
```

The JSON helper exposes multiple privileged actions. Restrict its management
identity separately from untrusted workloads. Legacy JuiceFS also requires
the fixed `install-juicefs` command. Review other management actions before
removing broad sudo grants.

1. Inventory existing profiles and stage verified adapters. Build a guest
   with the matching helper, `/dev/fuse`, `runuser`, systemd, mount utilities
   and the intended sudo rules. Validate the rules with `visudo -cf`.
2. Boot a disposable instance. Check `sudo -n -l`, then invoke
   `sudo -n -- /usr/local/bin/sbx-guest-helper install-storage-plugin DRIVER`
   with the adapter on stdin. Check its reply and file ownership. Send
   `{"action":"storage-plugin-ready","storage_plugin":"juicefs"}` for a
   staged JuiceFS adapter to `sudo -n -- /usr/local/bin/sbx-guest-helper`.
   Compare both digests, then exercise mount, health and unmount.
3. Upgrade the node and control service before enabling typed profiles.
   Older helpers can reject the new request fields. Keep the old image
   and node artifacts available until both legacy and typed probes pass.

## Profile and secret model

A `StorageProfile` has one explicit `driver` and exactly one matching
driver-specific object. Unknown JSON fields, mismatched objects, multiple
objects, inline credentials, credentialed endpoints, and legacy fields mixed
into a typed profile are rejected. Profiles are immutable. Create a new profile
ID to change configuration.

Every secret reference is a project-scoped ID. Control-plane `storage-secret`
objects contain ownership metadata only. Secret values remain in node-local,
private JSON documents in the configured secret directory. The control plane
rejects missing references and references owned by another project before a
profile is accepted. Both cases return HTTP 400 with the same body
`{"code":"invalid_secret_ref","message":"storage secret reference is unavailable"}`.
Conflicting secret registrations return a generic 409 without the existing
name or project. Unknown fields are rejected before persistence. A real store
failure returns 500. Profile GET/LIST responses, catalogs, status reports,
logs, errors, and process argument vectors contain references, never secret
values.

For typed drivers, each node-local secret document is named `<reference>.json`
and has this form:

```json
{"VALUE":"credential material"}
```

The file and its parent directory must be mode `0600` and `0700` or stricter.
The raw JSON envelope is limited to 131072 bytes (128 KiB), including
escaping and whitespace. The decoded `VALUE` is limited to 65536 bytes
(64 KiB). Both limits apply independently. Newlines are supported for SSH
private keys and `known_hosts`. Symlinks, empty values, extra fields and NUL
bytes are rejected.
The guest stages secrets as mode `0600` files in a fresh `0700` directory
under `/run/sbx-mounts`, separate from the ownership record.
The directory is removed immediately after both successful and failed plugin
launch. Plugin stdout and stderr are discarded because third-party diagnostics
can echo credentials.

### LayerFS

The `layerfs` object supports:

- `store_name` (required) and optional `branch`.
- `store_dsn_secret_ref` (required) for the remote-store PostgreSQL DSN.
- optional object-store `endpoint` and `bucket`.
- optional paired `access_key_secret_ref` and `secret_key_secret_ref`.

The plugin adapter receives `mount --store NAME --dsn-file FILE`, followed by
optional branch and object-store options and the mount target. Credential file
options are `--access-key-file` and `--secret-key-file`.

### JuiceFS

The `juicefs` object supports:

- `volume_name` and `meta_url_secret_ref` (required).
- optional `storage_type`, `bucket`, and `endpoint`.
- optional paired `access_key_secret_ref` and `secret_key_secret_ref`.

The plugin adapter receives `mount --volume NAME --meta-url-file FILE` and
optional storage options. The metadata URL is never an argv value. The adapter
must read it from the supplied mode `0600` file. This file-based adapter
contract is required even when an upstream JuiceFS build normally accepts a
metadata URL positional argument.

### SSHFS

The `sshfs` object supports:

- `host`, `user`, `remote_path`, and `private_key_secret_ref` (required).
- `port`, defaulting to `22`, with an allowed range of `1..65535`.
- exactly one of `known_hosts_secret_ref` or `host_key_fingerprint`.
- `strict_host_key_checking`, which may be omitted or set only to `yes`.

The normalized profile always has `StrictHostKeyChecking=yes`. Values such as
`no` and `accept-new`, a missing host-key policy, and ambiguous simultaneous
policies are rejected. The adapter receives `--strict-host-key-checking=yes`,
an identity file, and either a known-hosts file or the fixed fingerprint. It
must not downgrade these checks.

### OSSFS

The `ossfs` object requires `endpoint`, `bucket`,
`access_key_id_secret_ref`, and `secret_access_key_secret_ref`. Optional fields
are `region`, `prefix`, and `use_path_style`. Endpoints are HTTP(S) origins
without user information, query strings, or fragments. Bucket names, regions,
and prefixes are validated. Prefixes must be clean relative paths.

The adapter receives `mount --endpoint ORIGIN --bucket NAME`, optional settings,
`--access-key-id-file FILE`, and `--secret-access-key-file FILE`.

## Mount containment and argument safety

A mount target is exactly `/data/<mount_name>`, where `mount_name` is a valid
Hybridbox ID. Nested paths, dot components, absolute paths outside `/data`,
control characters, whitespace-only names, option-like names, symlinks, and
duplicate targets are rejected. `/workspace`, `/run`, `/etc`, and `/home` are
not valid storage targets. Existing targets must be real directories, not
symbolic links.

All user-controlled values are validated before process creation. Option-like
leading `-` values, NUL bytes, control characters, malformed ports, hosts,
buckets, store names, and escaping prefixes are rejected. External commands are
started only with `exec.CommandContext` and an argv array. No storage profile
field is concatenated into a shell command.

The common adapter invocation ends with optional `--read-only` and the local
mount directory corresponding to `/data/<mount_name>`. Plugin adapters must not
log credential file contents or copy them into their own persistent state.

## Storage networking

Initial `MountAll` and `HealthProfiles` run **before** activation of the
creator or clash workload proxy. The adapter receives no workload proxy
configuration. The following matrix covers typed mounts.

| Workload egress | Storage path at mount time |
| --- | --- |
| `offline` (disabled) | Local SQLite/file data can run locally. Every remote endpoint requires an approved forward. Missing coverage fails before launch with `storage_network_unapproved`. |
| `creator` | Use approved storage forwards. Without mappings, only routes already permitted by the guest network can work. The creator proxy is unavailable at initial mount. |
| `clash` (relay) | Same storage path as creator. The workload relay and its proxy credentials are unavailable at initial mount. |
| Direct (`host` or existing guest routing) | With no mapping the adapter uses guest networking subject to runtime policy. With mappings, all declared remote endpoints require coverage. |

The node administrator supplies `--storage-endpoints` with a profile-to-URL
map. List exact DNS names and ports, including metadata, object origins,
virtual-host buckets or redirects used by the adapter. The accepted defaults
are HTTP 80, HTTPS 443, Redis or Rediss 6379, PostgreSQL 5432 and SSH 22.
For example, `{"sample":["postgres://metadata.example","https://objects.example"]}`
grants two routes. Approval grants no wildcard or arbitrary TCP destination.

The node compares the host and port of each declared endpoint in memory.
Forwarded DSNs must be single-server PostgreSQL URLs, or for JuiceFS also
Redis, Rediss or hostless absolute `sqlite3` URLs. Supported query keys are
`sslmode`, `connect_timeout`, `application_name` and `timeout`. Ambiguous
routes and remote object storage without an explicit origin fail closed.
Keep DSNs out of endpoint configuration, logs and diagnostics.

For each approved endpoint the node pins host DNS and creates a dynamic SSH
reverse forward. The guest starts loopback listeners before the launcher
and bind-mounts a private hosts file in the adapter unit. The original names
remain available for TLS and SSH verification. This requires systemd with
`--expand-environment=no` and Linux `open_tree` and `move_mount` support.
Health checks the listeners, reverse ports and filesystem. A new dynamic
port can reconnect the same route. Changing an endpoint requires unmount.
Rollback, revocation and teardown stop owned listeners. The node also closes
its reverse forwards when access is revoked or the sandbox stops.

## Legacy compatibility

An old profile with no `driver` and no typed objects retains its original JSON
shape. Only historical `redis`, `rediss`, `postgres`, `postgresql`, and `sqlite3`
metadata URLs normalize to JuiceFS for driver selection. This includes old
`postgres://` records and the existing top-level `MetaURL` and `SecretRef`
fields. The legacy guest mount path and secret document format are unchanged.
A missing, malformed, credentialed, or unknown-scheme metadata URL does not
select JuiceFS. The four network schemes require a host. SQLite accepts a
hostless path. Existing usernames without passwords remain usable by the
guest. New API submissions reject user information. Typed JuiceFS profiles
must use `meta_url_secret_ref`. Inline
`meta_url` is not accepted in the typed form.

Existing JSON rows in the `objects` table require no migration. The control
schema remains version 3 and both SQLite and PostgreSQL use the same typed JSON
serialization.

Host shares use `host-readonly://ID` or `host://ID` with the exact profile
ID, read-only policy and no driver, typed config or secret. The legacy
JuiceFS archive and the typed JuiceFS adapter install independently.

### Operator migration and rollback

1. Before upgrading, take a protected backup. Inventory profile IDs, projects,
   secret references, target paths, node recipes and pending operations
   without exporting secret values. Flag ambiguous profiles and invalid URLs.
2. An unchanged legacy POST may replay an existing row before backfill.
   For each historical reference, have the administrator confirm ownership
   and provision the private file on each eligible node. Register only
   `id`, `name` and `project` via `POST /v1/storage-secrets` in the owning
   project. Unregistered references on new or changed rows and every typed
   replay fail validation. Use new IDs for changes to immutable profiles.
3. Existing legacy sandboxes can stop and start with clean nested targets
   below `/data`. New sandbox declarations and all typed mounts require a
   single valid name. Plan replacement sandboxes and update workload paths
   before switching profiles. Retain the legacy archive for old sandboxes.
4. For rollback, stop typed workloads, complete cleanup and verify all
   forwards are closed before reverting helper, node and control artifacts.
   Restore legacy declarations and staged archives. Keep the backup and
   reconcile any newer writes before restoring state. No DDL is needed.

## Lifecycle and diagnostics

Typed mounts first resolve the driver, validate the profile and target, verify
plugin installation, transfer the verified plugin to the guest, check guest
FUSE availability, load same-project secrets, and then run the guest adapter.
Optional-only staging and installation
failures are recorded by target in the node journal. A required user of the
same driver and installation mode makes the artifact mandatory. The first
required failure code reaches the operation error and runtime reason.
Older helpers may omit `error_code`. Successful mounts are tracked for health
checks and duplicate-mount rejection.

Unmount tries `fusermount3 -u TARGET`, `fusermount -u TARGET` and
`umount -- TARGET` for up to three rounds. Stop, forced stop, deletion,
revocation and shutdown use journaled profiles without sending credentials.
On failure, the helper inspects mountinfo before compensating. It skips
unmount commands for an absent mount and rechecks after an attempted
detach. The non-sensitive `mount.json` survives a busy mount, an uncertain
mount table or an unconfirmed unit stop for recovery by a new helper.
Credential removal is attempted at launcher exit independently of rollback.
A killed helper may miss deferred cleanup. Inspect the private runtime on
recovery and retry owned cleanup before retiring the guest.

Stable diagnostic codes are:

| Code | Meaning |
| --- | --- |
| `storage_plugin_not_installed` | The selected administrator-staged plugin is absent or unsafe. |
| `fuse_unavailable` | The configured FUSE device cannot be used. |
| `invalid_storage_driver` | The driver is missing, unknown, or has no valid profile. |
| `invalid_storage_profile` | Typed profile validation failed. |
| `invalid_mount_target` | The target escapes containment, is unsafe, or is duplicated. |
| `storage_install_failed` | Verify the staged binary, helper and installation policy. |
| `storage_network_unapproved` | Configure exact approved storage forwards for remote endpoints. |
| `storage_network_unreachable` | Check the approved routes, SSH reverse ports and guest listeners. |
| `storage_mount_failed` | The adapter failed and its output was withheld. |
| `storage_mount_unavailable` | A previously mounted dataset is no longer active. |
| `storage_unmount_failed` | Bounded unmount retries or owned-directory cleanup failed. |

Real filesystem interoperability, sustained I/O, and platform-specific mount
acceptance remain separate operational validation steps. A successful unit test
with a fake adapter verifies process and credential boundaries, not upstream
FUSE driver correctness.

## CLI

Create typed profiles with a strict JSON file and manage their lifecycle with:

```
hbx storage create --file PROFILE.json
hbx storage list
hbx storage get PROFILE_ID
hbx storage delete PROFILE_ID
```

`hbx storage add --file PROFILE.json` remains an alias for creation. Sandbox
creation accepts repeatable `--storage PROFILE[=MOUNT_NAME|/data/MOUNT_NAME]`.
The default target is `/data/PROFILE`. The existing `--mount` form remains
available. Mounts are required and read-only unless `--writable` is explicit.
Profile deletion returns 409 until every referencing sandbox has observed
`deleted` and no pending, running or unknown command still references it.
