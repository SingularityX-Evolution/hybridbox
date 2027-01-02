# Runtime images and Linux host setup

Managed nodes use only Debian Slim. Follow the [node image guide](../scripts/images/README.md)
for both Mac and Linux. The separate `lab_cloud_images` pins in `manifest.json` are for standalone lab builds only.

On Mac, the runtime generates a
plain Lima/vz template, pre-provisions unique SSH host/client keys, mounts a separate
owned workspace disk, and installs the compiled native `sbx-guest-helper` over pinned
SSH. No host directory or SSH agent is shared. The strict Seatbelt profile closes all
INET egress; only the VM-specific local SSH endpoint and Unix/vsock control are
allowed. This is intentionally offline. Shared remote JuiceFS endpoints require an
explicit host service tunnel or a separately approved `trusted_lab` experiment.

For standalone lab builds, `fetch.py arm64 FILE.img` downloads the pinned Ubuntu
24.04 cloud image and verifies its checksum. The Mac smoke test below requires
the Debian Slim disk instead.

`fetch.py kernel FILE.tar.xz` obtains the fixed laboratory kernel source.
`fetch.py juicefs-arm64 FILE.tar.gz` (or `juicefs-amd64`) fetches the pinned
JuiceFS archive. Supply that archive to Agent `--juicefs`; host and guest verify
its pinned checksum before the narrow helper atomically installs the binary.
`python3 scripts/prepare-mac.py --image PATH --image-sha256 HASH` verifies a raw
Debian Slim ARM64 disk against the approved unpacked SHA-256 and writes CLI and
node environment JSON recipes without creating a VM. Add `--with-juicefs` to
also fetch the pinned archive for use with the optional `--juicefs` flag.
Use a native Linux builder with qemu-img, rsync, e2fsprogs, build-essential, flex,
bison, libelf-dev and libssl-dev already installed. `build-firecracker.sh` converts
the lab Ubuntu image into a partitionless ext4 rootfs and installs the matching
guest helper. Pass `--with-juicefs` after the output directory only if a
preinstalled JuiceFS binary is required. Nodes still need a configured archive
to approve and verify JuiceFS mounts.
It records installed guest package versions and output SHA256. `build-kernel.sh`
enables built-in virtio, ext4, FUSE and kernel IP setup. Package resolution at image
build time is recorded, not claimed bit-reproducible; release only the hashed output.

### Ubuntu locale files for Firecracker

Both image builders run `prepare-locale.py` inside the guest chroot. It keeps
`/etc/default/locale` as a regular file and points `/etc/locale.conf` back to it.
If Ubuntu forces the opposite link at boot, the builder copies the effective
`debian.conf` into `/etc/tmpfiles.d/` and removes the force flag on that rule
alone. This preserves the locale written to each private disk before boot.
Proxy updates use `/etc/environment` independently.

Rebuild older images and refresh their digests before using capsule bindings.
If the guest locale differs from the binding, the guest helper refuses readiness.

## Developer & AI agent toolchain base image

`dev-toolchain.json` and `build-dev-toolchain.sh` define a read-only golden base
image tailored for coding agents and developer workspaces on top of the same
checksum-pinned Ubuntu 24.04 LTS cloud image in `manifest.json`. It pre-installs:

- Core CLI utilities: `git`, `curl`, `jq`, `ripgrep`, `ca-certificates`, `openssh-server`, `fuse3`, `sudo`, `build-essential`, `pkg-config`
- Language toolchains: Python 3.12 (Ubuntu 24.04 apt), Node.js 22 LTS (verified pinned tarball via `--node-tarball` + `--node-sha256`), and Go 1.27.2 (verified pinned tarball via `--go-tarball` + `--go-sha256`)
- Pre-installed native `sbx-guest-helper` baked into `/usr/local/bin/sbx-guest-helper` with its SHA-256 recorded in `/etc/hybridbox/guest-helper.sha256` (note: current Firecracker and Mac VZ runtimes still upload/verify the configured helper over SSH during startup; skipping SSH upload when the pre-installed digest matches is a separate future runtime optimization and is not claimed as active yet)
- Non-root user `sbx` (UID/GID `1000`), `/workspace` mount point (`nodev,nosuid`), and RAM-only `tmpfs` mounts for `/run/sbx-secrets` (`mode=0711`, root-owned, matching `internal/guest/workload_linux.go`) and `/run/sbx-mounts` (`mode=0755`)

All non-root user IDs (`uid`/`gid` in `1..65533`), required mount paths and
modes (`/workspace` on `ext4`, `/run/sbx-secrets` on `tmpfs` with matching
`mode=0711,uid=0,gid=0,noexec,nosuid,nodev`, `/run/sbx-mounts` on `tmpfs` with
`mode=0755`), toolchain version formats, and safe dedicated `install_dir`
subdirectories (under `/usr/local/` or `/opt/`) are validated once from
`images/dev-toolchain.json` before any mount or write and shared directly by
both plan inspection and native Linux builds (installing Go/Node into fresh
directories before bind-mounting host `/dev` and `/proc`).
Real builds require a native-architecture Linux root builder (cross-architecture
`chroot` is rejected), verify all pinned checksums and ELF headers with explicit
non-`assert` checks, assert installed versions/UID/GID/mode inside the guest
before finalizing, and refuse to delete the staging directory unless `/proc/mounts`
confirms every bind/proc/loop submount has detached cleanly. Live guest workload
credential installation and verification remain part of hardware KVM/VZ
acceptance.

The builder supports an optional pluggable hook under `images/cow/` (not present
in the base tree; active only when a regular executable script exists or is
explicitly passed via `--cow-hook`, failing closed if an explicit `--cow-hook`
is missing or non-executable) so overlayfs and read-only seed-drive early boot
units can be layered cleanly without modifying this script. Inspect the
deterministic build plan on any platform without root or KVM:

```sh
images/build-dev-toolchain.sh --dry-run --print-plan --arch amd64
```

Use `fetch.py firecracker-arm64 FILE.tgz` (or `firecracker-amd64`) to fetch the
checksum-pinned Firecracker 1.17.0 release. Install its same-version Firecracker and
jailer statically linked upstream binaries at
root-owned, non-writable paths. Keep the image directory root-owned. Managed nodes use
`/var/lib/hybridbox/images/debian-slim/vmlinux` and
`/var/lib/hybridbox/images/debian-slim/rootfs.ext4`. Create an empty root-owned state directory.
The helper checks both version strings. Lifecycle contracts follow the pinned
[jailer implementation](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/jailer/src/env.rs)
and [API schema](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/firecracker/swagger/firecracker.yaml).
The host helper takes **no arguments**; it reads `/etc/hybridbox/host-helper.json`:

```json
{
  "state_dir": "/var/lib/hybridbox/firecracker",
  "image_dir": "/var/lib/hybridbox/images",
  "firecracker": "/usr/local/libexec/firecracker",
  "jailer": "/usr/local/libexec/jailer",
  "uid": 1001,
  "gid": 1001,
  "agent_uid": 1000,
  "max_vms": 2
}
```

Use dedicated service UID/GID values present on the target host. Grant the node's
service account sudo permission only for `/usr/local/libexec/sbx-host-helper` without
arguments. The helper never accepts state roots, executable paths, shell scripts or
arbitrary host network commands from stdin. It verifies all approved image ancestors
are root-owned. Every VM has its own network namespace, TAP, veth and nftables
policy. Only host-initiated SSH and replies cross its boundary; no host-wide NAT or
forwarding settings are changed. The jailer supervises the VMM independently of the
node process. Stop is graceful SSH poweroff unless force is explicit. Delete refuses
a live VMM, removes owned compute/network state and preserves the separate workdisk.

The node validates and uploads the configured native guest helper during create or
start, and pins its SHA256 in the runtime record before attempting installation.
Changing only `helper_path` to an approved release location does not recreate a VM.
Readiness checks the installed digest; an interrupted update remains unready until
retried. The privileged Linux host helper receives that digest and treats the helper
path as metadata; it never opens an agent-provided host binary path. Deploy the node
and host helper from the same build when upgrading this internal protocol.

Linux smoke verification requires a real `/dev/kvm` node. Build success or fake
command tests never count as a successful Linux microVM boot. Run the common CLI
create/exec/stop/start/delete acceptance script against the installed node and retain
boot IDs, image hashes and operation results as evidence.

The standalone `python3 images/verify-linux.py sandbox.json new-evidence-directory`
also exercises the narrow installed host helper. It publishes `result.json` only
after final cleanup inspection; failed inspection or unconfirmed shutdown produces
`status: failed` and a nonzero exit. If lifecycle verification and cleanup both fail,
the original exception remains primary and `cleanup_error` records the second
failure. Its guest marker check verifies persistence across stop/start. It reports
post-delete workdisk retention as `not_run`, because the current helper API does not
provide a safe retained-disk query; observing deleted compute is insufficient proof.
Reporting regressions run without Linux/KVM or subprocesses:
`python3 -m unittest discover -s scripts -p 'test_verify_linux.py'`.

For the real Mac test, build `cmd/sbx-runtime-smoke` with the project Go wrapper.
Pass the unpacked `debian-slim-arm64` disk to `--image`, its SHA-256 to `--sha256`,
a short, dedicated absolute path to `--state`, and the guest helper to `--helper`.
The command creates at most one 2 vCPU/2 GiB VM, checks guest
execution, the FUSE device, host/public TCP denial, workdisk persistence and
fresh adapter reconciliation, and stops the VM before writing its evidence.
It does not claim a FUSE mount merely because `/dev/fuse` exists; the storage
test is separate. When Lima uses its private usernet SSH forwarder, the same
host network policy applies.
