# Host limits and local recovery

The root-owned `/etc/hybridbox/host-helper.json` accepts the following
fields in addition to the installation paths, UIDs and resource budgets.

```json
{
  "seccomp_level": 2,
  "cgroup_v2": {"parent": "hybridbox.slice"},
  "disk_rate": {"bytes_per_second": 67108864, "ops_per_second": 4096},
  "network_rate": {"bytes_per_second": 16777216, "ops_per_second": 16384}
}
```

## Deployment requirements

* Use a release build of [Firecracker v1.17.0](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/firecracker/src/main.rs).
  Leave `seccomp_filter` unset to use the
  [built-in advanced filters](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/firecracker/src/seccomp.rs).
  The helper never passes `--no-seccomp` or the obsolete `--seccomp-level`.
  The optional `seccomp_level` policy field accepts only 2. Preflight
  checks that `--help` advertises `--seccomp-filter`. At boot and reentry
  the helper checks kernel seccomp mode 2 for every thread, including at
  least the API thread, VMM and all vCPUs. A failed check triggers local
  force stop and network teardown.
* For a custom policy, set `seccomp_filter` to the absolute path of a
  root-owned regular file compiled with seccompiler-bin (1 byte to 1 MiB).
  Optionally pin its lowercase SHA256 in `seccomp_filter_sha256`. Review
  the rules separately. Kernel mode 2 confirms filtering is active but
  cannot establish which system calls the policy permits. The helper
  removes stale copies before launch and passes `--seccomp-filter /seccomp.bpf`
  only when a file is configured.
* Require a writable unified cgroup v2 tree at `/sys/fs/cgroup` with cpu,
  memory, pids and io available and a dedicated parent. Jailer applies
  `cpu.max`, `memory.max` and `pids.max`. The
  [v1.17 Jailer parser](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/jailer/src/env.rs)
  rejects additional equals signs in `--cgroup`, so the helper writes
  `io.max` to the same VM child before launch. Where the kernel exposes
  [memory.swap.max](https://docs.kernel.org/admin-guide/cgroup-v2.html),
  the helper writes zero. It verifies all limits and group membership before
  InstanceStart. Empty child groups are retired on stop and delete.
* Place `state_dir` on ext4 or XFS backed by a standard block device.
  Both drives must resolve to the same device. Btrfs, ZFS, overlayfs and
  other filesystems with device major number 0 are unsupported. Allow
  enough space for full preallocation of writable root images (or bounded
  CoW overlay delta drives in `overlay-ro` mode) and work disks, including
  retained sparse files. Keep the configured free space reserve available.
* For M2 CoW disk modes (`auto`, `overlay-ro`, `reflink`, `copy`), keep the
  shared base rootfs root-owned and read-only (`is_read_only: true`), cap
  each sandbox writable delta with preallocated bounds under `io.max` /
  `disk_rate`, and enable XFS `FICLONE` only on verified XFS block devices
  with CoW-aware capacity accounting.
* To avoid rereading large immutable images on every launch, the operator
  can seal the final image with SHA-256 fs-verity on a supporting volume.
  Sealing is irreversible for that file. Keep a separate build artifact.
  The first launch still checks the entire file against the recipe SHA-256.
  The helper stores this mapping under `state_dir/verified-images` and
  checks the kernel's verity digest on each use. Ordinary images, unsupported
  algorithms and missing or mismatched mappings use full verification.
  The helper never enables verity or changes filesystem features itself.
* For M2 one-way Warm Pool buckets, idle pooled microVMs must remain
  zero-tenant and offline under default-drop `nftables` until claimed.
  Any claimed, failed, or stopped microVM is destroyed and never recycled
  into the pool.
* For M1 creator-side egress (`egress_mode: "creator"`), never enable host
  NAT bypass flags (`AllowPublicInternet` or `L4Allowlist`) alongside the
  creator tunnel; control-plane admission rejects such combinations.
  See [M1 creator egress](../../../docs/m1-creator-egress.md) and
  [M2 CoW, Warm Pool and snapshots](../../../docs/m2-cow-warmpool-snapshots.md).
* The host firewall drops IPv6 on the sandbox veth in input, output and
  both forwarding directions. Network setup journals the namespace and
  host table separately so cleanup can recover interrupted setup.
* The example rates are defaults per drive and per network direction.
  Both values in an override must be positive. The disk caps are 512 MiB/s
  and 65,536 ops/s, the network caps 128 MiB/s and 131,072 ops/s.
  The VM's aggregate read and write limits each use the disk rate.
* Validate the generated rules in an isolated Linux network namespace
  with `SBX_TEST_NFT=1` and the Firecracker test suite. Run an isolated
  KVM boot and stop before enabling service. Cross-compilation cannot
  confirm the kernel's filters, device controls or namespace teardown.

## Stop and concurrency

On x86, normal stop syncs the guest and requests a systemd reboot.
The kernel's `reboot=k` resets the i8042 controller and Firecracker exits.
On ARM the guest powers off through PSCI. If the verified VMM is still
alive after 45 seconds, the helper uses the forced containment path and
records an unclean stop. Check the operation result before reusing disks.

Upgrade the Linux CLI and host helper together after quiescing older
helpers. Both take the same per-sandbox flock for lifecycle changes.
Blank claims take both IDs in lexical order. Disk writers serialize
preallocation and shared template creation separately. The catalog
`.lock` comes last and protects inventory and admission. Capacity probes
only try the launch reservation nonblocking, so they can count resources
while a VM starts without waiting for disk preparation or guest SSH.

## Owner controls

Run as root on the Linux host or as the Lima owner on macOS. No node
identity or control-plane connection is required.

```sh
hbx node drain
hbx node panic-stop sb-example
hbx node panic-stop --all
```

On macOS, pass the same `--state` used for node connect, or the agent's
`--runtime-state` and `--lima` for a custom installation.
Drain writes `.drain` in the runtime root, blocks creates and starts,
and returns a live inventory. Panic-stop marks each selected local record
with `instances/<id>/panic-stop` to block relaunch and endpoint reissue,
including targets already stopped or awaiting a retry. Running instances
are forcibly powered off. Linux enumerates the VM's root-managed
`cgroup.procs` and treats the writable PID file as an extra hint. For each
target it checks jail inode and process ID arguments through the same
proc directory descriptor used for signaling. It attempts isolation even
if a process fails verification and reports incomplete cleanup as an error.

Lima's SSH-over-vsock disconnect closes guest reverse tunnels and triggers
agent proxy cleanup. A previously stopped VM with an inactive `ha.sock`
does not retain ownership of the old ephemeral TCP port. Work disks survive
unless the owner adds `--destroy-workdisk`. This deletes a verified
workspace and can cause permanent data loss.

Inspect the JSON failure list even when other targets succeeded. The
markers persist across agent restarts. After investigating, the owner
can clear the relevant marker locally to permit admission again.
Keep the marker on a machine whose work disk was destroyed until its
compute record is retired.
