Storage integration contract
============================

Explicitly typed LayerFS, JuiceFS, SSHFS and OSSFS profiles use the optional
plugin contract in `docs/storage-plugins.md`. The legacy untyped JuiceFS path
below remains unchanged for existing profiles.

`Manager.MountAll` provisions only profiles belonging to the sandbox project.
Profiles contain credential references; `LoadSecret` reads direct private JSON
files inside a private secret directory. Credentials travel over pinned SSH stdin
and remain under guest `/run` while mounted. Neither URLs nor logs carry passwords.

Before the first legacy JuiceFS mount on each boot, call `EnsureJuiceFS(ctx, endpoint, archive,
arch)`. `archive` is the node administrator's staged official JuiceFS **1.3.1
tar.gz**, not an executable path or a control-plane request field. The host and
guest independently verify the compiled release-asset SHA256 and Linux ELF
architecture. A fixed SSH helper command installs only `/usr/local/bin/juicefs`
atomically, then the host checks its digest. No runtime download, caller-selected
destination, or caller-supplied expected digest is accepted. The helper sudo rule
must permit its fixed `install-juicefs` argument. Rebuild helper and node together
when upgrading the pinned release.

Initial `MountAll` and `HealthProfiles` run before the creator or clash
workload proxy starts. Configure `--storage-endpoints` on the node with exact
DNS host and port approvals, including DSN metadata and object origins.

| Workload egress | Typed storage at initial mount |
| --- | --- |
| `offline` | Local SQLite/file data or approved storage forwards only. An uncovered remote endpoint returns `storage_network_unapproved` before launch. |
| `creator` | Use approved forwards or independently permitted guest routes. The creator proxy is unavailable during mount. |
| `clash` (relay) | Use approved forwards or independently permitted guest routes. The workload relay is unavailable during mount. |
| Direct (`host` or existing routing) | Without mappings, guest network policy controls reachability. Configured mappings must cover every declared remote endpoint. |

The agent checks typed DSN endpoints in memory and forwards only the
administrator-approved routes. The guest starts per-mount listeners,
uses private hosts in the adapter service and publishes its FUSE mount.
Health reconnects a changed reverse port for the same endpoint. Rollback,
revocation and unmount close the owned routes. Typed credential files
are removed at launcher exit.

For an offline VM, configure the node with an administrator-approved list of
metadata and object-service endpoint URLs. Create a `StartForwardSet` for the
sandbox/profile, return its `Mappings` from `Manager.PrepareNetwork`, and retain
the set until unmount, sandbox stop/deletion, policy revocation, or agent shutdown.
Rebuild it after each guest boot; monitor `Done()` and degrade readiness on loss.
Close the old set before replacing its configuration. Strict remote metadata
mounts without an approved mapping fail closed.

The endpoint list grants exact DNS hostname/port pairs. Host DNS is resolved once
and pinned for the set's lifetime; payloads cannot choose another destination.
Loopback origins require the explicit local-test option; link-local, multicast,
and unspecified origins are rejected. Private company addresses are supported.
Literal IP URLs, wildcard endpoints, Unix metadata sockets, and storage schemes
outside the validated list are unsupported. Include exact virtual-host bucket
names and any required redirect destinations; an unlisted destination stays
blocked by the VM network boundary.

Each fixed host destination is connected through a private Unix socket and an
independent SSH reverse listener. A root guest helper binds a reserved loopback
address at the endpoint's original port. The JuiceFS unit has a private hosts
file, preserving the original URL, TLS server name, and certificate validation.
The FUSE mount is published to the guest main namespace using Linux
`open_tree`/`move_mount`; this requires a Linux guest kernel with these APIs and
guest root mount capabilities. It does not modify the Mac host or global guest
DNS. The published mount is detached before stopping the private FUSE unit.

`MountAll` and `Health` return required failures as errors. A directory alone is
never a mount success: `/proc/*/mountinfo` must identify exactly `fuse.juicefs` for legacy mounts. Typed adapters
must report `fuse.<subtype>`. Plain `fuse` and `fuseblk` are rejected.
Read-only
requests also require a kernel read-only mount flag. Unmount removes owned units
and transient credentials; `/workspace` data stays persistent.
Initial mount failures attempt bounded cleanup of their recorded units and
transient credentials. An unverifiable unit stop is an error; credentials are
not reported cleaned while a process may still use them. Health also probes the
mounted filesystem rather than relying solely on its mount-table entry.

Validation layers
-----------------

- Unit tests cover profile boundaries, secret permissions/symlinks, endpoint
  validation, required-mount failure, and read-only propagation.
- `-tags integration` exercises actual local SSH and tailcat/WireGuard streams.
- `-tags localvm -run TestLocalVM` requires explicit `SBX_TEST_GUEST_ENDPOINT`
  JSON and an already owned Linux guest with the built helper and JuiceFS 1.3.1.
  It creates only `/workspace/sbx-fuse-fixture`, `/data/sbx-fuse`, and temporary
  fixture units/files, then unmounts and removes transient files. It does not
  create or start VMs. The fixture requires temporary guest sudo for setup.
  The tests validate actual FUSE, PTY, persistence, read-only writes, scoped DNS,
  reverse SSH, and TLS hostname validation.
  With `SBX_TEST_JUICEFS_ARCHIVE` set, the local-VM suite additionally checks
  guest-side verified installation and rejection of a modified archive.

The local SQLite/file fixture does not verify a company shared JuiceFS volume,
remote metadata/object services, throughput, concurrent writers, or cross-NAT
networking. Those require the later three-node acceptance environment.
