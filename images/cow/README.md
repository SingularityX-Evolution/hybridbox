# Read-only base images

Use a native kernel with built-in overlayfs, ext4, tmpfs, devtmpfs and
virtio block support. Enable CONFIG_OVERLAY_FS=y before building the kernel.
Run `images/cow/install.sh /mnt/guest` on a dedicated Linux image builder
with a fresh Firecracker root mounted there. Verify the guest contains
pivot_root, mount, GNU tar, sha256sum, systemd, ssh-keygen and the current
guest helper. Unmount, recompute the image digest and publish the image
root-owned, mode 0444, on the same block volume as the state directory.
Select `--cow-mode overlay-ro` or `--cow-mode reflink` for this image.
The latter also requires XFS with clone support. Use `copy` for legacy
images. Keep each node's image catalog compatible with its selected mode.

The drive order is base, workspace, optional seed, delta. The kernel
command line pins the complete seed including padding. A blank boot has
no sandbox ID. A successful claim replaces the temporary links with files
in the private delta and subsequent boots omit the seed drive. Idle pool
machines use a fresh empty workspace. Requests requiring new devices,
host mounts or a routed NIC take the normal cold path.

## Node configuration

For example, save this array in a private node configuration file and pass
its absolute path to the agent with `--warm-pool-config`.

```json
[{"environment":"dev","vcpu":2,"memory_mib":2048,"disk_gib":4,"target":1}]
```

The environment must be in the local approved catalog. On Linux the pool
requires a seed-enabled image. On macOS use `--cow-mode auto` to probe APFS.
The first plain VZ boot for an image, helper digest and workspace size
builds a separate offline template. Provision sufficient space for both
the cached template and an independent writable clone. Host shares keep
their own partitioned disk layout and take the normal startup path.

Replenishment reserves a physical core and 512 MiB of host memory, and
leaves an additional GiB above the disk floor. Admission on the host
includes blank machines. The scheduler counts only assigned CPU, memory
and VM slots because foreground work may evict idle blanks. Use
`hbx node warm-pool status --node NODE_ID --json` as a project owner or
operator to inspect current targets and ready and warming counts.
