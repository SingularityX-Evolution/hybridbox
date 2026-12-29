# Typed FUSE storage plugins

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
before mounting. The guest sudo policy must permit only the fixed helper
invocation `install-storage-plugin <driver>` with a validated driver enum; it
does not accept a caller-selected destination or digest. Plugin processes use
exact argument vectors, never a shell.
Transient credentials are written below the guest's private `/run/sbx-mounts`
directory, and the guest checks `/dev/fuse` before a typed mount.

The four driver names are `layerfs`, `juicefs`, `sshfs`, and `ossfs`. An unknown
name is an error. It never falls back to JuiceFS.

## Profile and secret model

A `StorageProfile` has one explicit `driver` and exactly one matching
driver-specific object. Unknown JSON fields, mismatched objects, multiple
objects, inline credentials, credentialed endpoints, and legacy fields mixed
into a typed profile are rejected. Profiles are immutable; create a new profile
ID to change configuration.

Every secret reference is a project-scoped ID. Control-plane `storage-secret`
objects contain ownership metadata only. Secret values remain in node-local,
private JSON documents in the configured secret directory. The control plane
rejects missing references and references owned by another project before a
profile is accepted. Profile GET/LIST responses, catalogs, status reports,
logs, errors, and process argument vectors contain references, never secret
values.

For typed drivers, each node-local secret document is named `<reference>.json`
and has this form:

```json
{"VALUE":"credential material"}
```

The file and its parent directory must be mode `0600` and `0700` or stricter.
Symlinks, empty values, extra fields, NUL bytes, and values over 64 KiB are rejected. The
document may contain newlines for SSH private keys and `known_hosts` data.
Secret values are staged in a private per-mount directory as mode `0600` files.
The directory is removed immediately after both successful and failed plugin
launch. Plugin stdout and stderr are discarded because third-party diagnostics
can echo credentials.

### LayerFS

The `layerfs` object supports:

- `store_name` (required) and optional `branch`;
- `store_dsn_secret_ref` (required) for the remote-store PostgreSQL DSN;
- optional object-store `endpoint` and `bucket`;
- optional paired `access_key_secret_ref` and `secret_key_secret_ref`.

The plugin adapter receives `mount --store NAME --dsn-file FILE`, followed by
optional branch and object-store options and the mount target. Credential file
options are `--access-key-file` and `--secret-key-file`.

### JuiceFS

The `juicefs` object supports:

- `volume_name` and `meta_url_secret_ref` (required);
- optional `storage_type`, `bucket`, and `endpoint`;
- optional paired `access_key_secret_ref` and `secret_key_secret_ref`.

The plugin adapter receives `mount --volume NAME --meta-url-file FILE` and
optional storage options. The metadata URL is never an argv value. The adapter
must read it from the supplied mode `0600` file. This file-based adapter
contract is required even when an upstream JuiceFS build normally accepts a
metadata URL positional argument.

### SSHFS

The `sshfs` object supports:

- `host`, `user`, `remote_path`, and `private_key_secret_ref` (required);
- `port`, defaulting to `22`, with an allowed range of `1..65535`;
- exactly one of `known_hosts_secret_ref` or `host_key_fingerprint`;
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
and prefixes are validated; prefixes must be clean relative paths.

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

## Legacy compatibility

An old profile with no `driver` and no typed objects retains its original JSON
shape. Only historical `redis`, `rediss`, `postgres`, `postgresql`, and `sqlite3`
metadata URLs normalize to JuiceFS for driver selection. This includes old
`postgres://` records and the existing top-level `MetaURL` and `SecretRef`
fields. The legacy guest mount path and secret document format are unchanged.
A missing, malformed, credentialed, or unknown-scheme metadata URL does not
select JuiceFS. Typed JuiceFS profiles must use `meta_url_secret_ref`; inline
`meta_url` is not accepted in the typed form.

Existing JSON rows in the `objects` table require no migration. The control
schema remains version 3 and both SQLite and PostgreSQL use the same typed JSON
serialization.

## Lifecycle and diagnostics

Typed mounts first resolve the driver, validate the profile and target, verify
plugin installation, transfer the verified plugin to the guest, check guest
FUSE availability, load same-project secrets, and then run the guest adapter. Optional mount failures remain visible in mount results;
required failures prevent readiness. Successful mounts are tracked for health
checks and duplicate-mount rejection.

Unmount uses bounded retries in this order: `fusermount3 -u`, `fusermount -u`,
then `umount -u`. It uses the same exact-argv rule and removes only the owned,
empty mount directory after success. Sandbox destruction, access revocation,
and agent shutdown pass journaled profiles to the same cleanup path. Transient
credential directories are removed regardless of mount outcome. A failed
unmount leaves cleanup incomplete and visible rather than claiming success.

Stable diagnostic codes are:

| Code | Meaning |
| --- | --- |
| `storage_plugin_not_installed` | The selected administrator-staged plugin is absent or unsafe. |
| `fuse_unavailable` | The configured FUSE device cannot be used. |
| `invalid_storage_driver` | The driver is missing, unknown, or has no valid profile. |
| `invalid_storage_profile` | Typed profile validation failed. |
| `invalid_mount_target` | The target escapes containment, is unsafe, or is duplicated. |
| `storage_mount_failed` | The plugin failed; potentially sensitive output was withheld. |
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
A profile still referenced by a live sandbox cannot be deleted.
