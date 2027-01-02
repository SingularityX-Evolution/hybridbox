# Debian Slim guest disks

Use a **dedicated native Linux builder** with Docker BuildKit, root access and at least 20 GiB of scratch space. Never build on the MBP, vm11, vm21, vm22 or vm24. Run the commands from the repository root. Use an amd64 host for amd64 and an arm64 host for arm64, including the Apple VZ guest. The Mac uses a Linux ARM64 guest.

## Build

Install Docker with BuildKit and the distribution packages `e2fsprogs fdisk dosfstools mtools zstd coreutils tar gzip` on the builder. Supply a native Linux ELF `sbx-guest-helper` from the same release. Output directories must be new. Use a disposable Docker daemon for the build cache.

```sh
arch=$(dpkg --print-architecture)
helper="$PWD/bin/linux-$arch/sbx-guest-helper"
sudo scripts/images/build-debian-slim-firecracker.sh "$arch" "fc-$arch" "$helper"
sudo scripts/images/build-toolchains-layer.sh "$arch" "tools-$arch"
# On the arm64 builder only
sudo scripts/images/build-debian-slim-macvz.sh arm64 vz-arm64
```

Insert `--dry-run` immediately after the script name for an offline plan. No disk is created in that mode. The scripts export a container, normalize timestamps, populate a sparse ext4 with `mkfs.ext4 -d`, run `e2fsck -fn`, compress with `zstd -19 -T0`, and test the stream. The output includes `packages.lock`, `SHA256SUMS` and `SHA256SUMS.raw`. The Linux base targets 50–75 MiB and VZ targets 75–95 MiB. Both fail at 100 MiB compressed. Measure the actual outputs before publishing.

The default package snapshot is 20260101T000000Z. The Dockerfile pins the multi-architecture Debian Bookworm 20251229, Node 22.22.0 and Astral uv 0.9.21 image indexes by digest. Refresh the indexes and package snapshot together during security maintenance, checking both Linux architectures. For repeatable release builds, pass approved digest references for `BASE` (Debian Bookworm Slim), `NODE` (Node 22 Bookworm Slim) and `UV` (Astral uv) with `sudo env BASE=... NODE=... UV=... SNAPSHOT=... SOURCE_DATE_EPOCH=... scripts/images/...`. Keep these inputs, builder tool versions and the helper digest with the release. Use digests for overrides too, as tags can move. Package locks and filesystem parameters alone do not guarantee byte-identical images.

* Firecracker uses the external Firecracker kernel and a 4 GiB root disk. Copy mode accepts the existing debugfs key injection. Overlay mode uses the existing hash-checked raw seed and PID 1 overlay setup. The network matches the kernel's static eth0 /30. The seed service accepts an optional administrator-provided proxy environment file at `/etc/hybridbox/proxy.env`.
* VZ uses a sparse 5 GiB raw GPT disk with a FAT ESP, systemd-boot, Debian cloud kernel, compact initramfs and ext4 root. The POSIX seed service understands Lima 2.2.1 cidata, initializes SSH, and mounts declared VirtioFS shares read-only. Networkd configures DHCP. Locality provisioning and inspection use the base shell and tzdata without the optional toolchains. The profile sets PAM locale variables and the timezone. The slim image does not ship a full archive of generated glibc locales. Lima's trusted boot script runs after SSH and handles provisioning and the guest agent in non-plain mode. Do not attach an untrusted cidata disk. This seed adapter supports the Hybridbox template, not arbitrary NoCloud YAML.
* The optional 4 GiB ext4 contains Python, uv, Node 22, Go, Rust, Cargo, GCC, G++, make, pkg-config and OpenSSL headers. A separate Docker stage runs smoke tests against the minimal base. Login shells activate the tools with `/etc/profile.d/hbx-toolchains.sh`. Keep compiler caches in the guest user's home.

## Native CI

The node-images workflow builds on native Ubuntu 24.04 amd64 and arm64 runners. It compiles the pinned Linux source using checksum-verified Firecracker 6.1 configurations, then checks that all required block, networking, loop and ext4 drivers are built in. VZ uses the Bookworm cloud-arm64 kernel. Every entry in `vz-modules` must be built in or present in both the guest and its initramfs. Linux names the ISO 9660 module `isofs`. The second VZ block device is a virtio disk even when the host backs it with NBD.

The workflow checks disk structures and runs the mounted toolchain smoke test in a chroot. It does not boot a VM. The compressed Linux base plus kernel must stay below 100 MiB. The same limit applies to the VZ image. CLI, helper and Lima downloads are separate. The finalize job checks all seven archives with `scripts/package-node-release.py --verify-node-images images-out`. Publishing requires a manual main-branch dispatch with a nonempty image tag. Tags beginning with v are reserved for CLI releases.

## Verify on the builder

Run as root in the output directory, substituting the corresponding filename for each build. Use a fresh verification directory.

```sh
sha256sum -c SHA256SUMS
file=$(awk '{print $2}' SHA256SUMS)
zstd -t "$file"
stat -c '%n %s bytes' "$file"
mkdir verify
raw=${file%.zst}
zstd -d --sparse "$file" -o "verify/$raw"
(cd verify && sha256sum -c ../SHA256SUMS.raw)
du -h "verify/$raw"
case "$raw" in
  *.img) sfdisk --verify "verify/$raw"
         dd if="verify/$raw" of=verify/root.ext4 bs=1M skip=161 count=4958 conv=sparse
         e2fsck -fn verify/root.ext4 ;;
  *.ext4) e2fsck -fn "verify/$raw" ;;
esac
```

## Publish and attach

Use the existing `scripts/package-node-release.py` signing, relay and bootstrap arguments. Supply the following additional arguments for each target. The packager requires a zstd-compressed Debian Slim disk on Mac and a zstd-compressed rootfs and kernel on Linux. The base must total less than 100 MiB on the wire. The packager streams each archive to compute its raw digest. Approve the Mac raw digest separately. The bootstrap CLI stays uncompressed.

```sh
# Example additions for a native Linux target
--target "linux/$arch" --linux-$arch-rootfs "fc-$arch/rootfs-linux-$arch.ext4.zst" \
  --linux-$arch-kernel "vmlinux-linux-$arch.zst" \
  --linux-$arch-toolchains "tools-$arch/toolchains-linux-$arch.ext4.zst"

# Example additions for Apple VZ
--target darwin/arm64 --image vz-arm64/debian-slim-arm64.img.zst \
  --image-sha256 "$(awk '{print $1}' vz-arm64/SHA256SUMS.raw)" \
  --toolchains tools-arm64/toolchains-linux-arm64.ext4.zst
```

The signed artifact size and SHA-256 cover the wire bytes. The environment digest covers the installed bytes. Node connect skips toolchains entirely. Linux still requires administrator-owned rootfs, kernel and helper. Install the new Debian files at `/var/lib/hybridbox/images/debian-slim/rootfs.ext4` and `/var/lib/hybridbox/images/debian-slim/vmlinux`. Node setup never falls back to files in the parent image directory.

### Upgrade an enrolled node

Publish a **new version** signed with the enrolled Ed25519 key. Keep the console origin, control URL, CA and grant key unchanged. Run the full host CLI containing `--upgrade` as the original service owner. Use the existing state directory (including `~/.sbx-node` for legacy installs). Stop any foreground Agent first. The installer and ordinary `node connect` resume the pinned enrollment. They cannot switch releases.

```sh
state="$HOME/.hbx-node"
# Example for a Mac. Use release-linux-amd64.json or release-linux-arm64.json on Linux.
# Hash the trusted per-target envelope emitted by the packager, without a trailing newline.
pin=$(shasum -a 256 release-darwin-arm64.json | awk '{print $1}')
test "${#pin}" -eq 64 && hbx node connect --upgrade --state "$state" --release-sha256 "$pin"
hbx node doctor --state "$state"
```

The envelope hash is optional. Signature, enrollment pins and the device's authenticated NodeID are always checked. Omit pairing, server and capacity flags. The upgrade keeps the current limits and VM state. Migrate sandboxes that need older images before upgrading. After verifying the new binaries and base, the upgrade switches the signed toolchain authorization and both catalogs together. Each catalog contains only `debian-slim-{arch}`. Once the managed service is running, the upgrade prunes superseded `releases/VERSION` directories and inactive `.release-metadata-*` directories. A cleanup warning leaves the new service running. Administrator-owned host files and VM disks are outside this cleanup. Custom service files are preserved and block automatic replacement. If activation succeeds but service startup fails, run `hbx node service install --state "$state"` and check `node doctor`.

On Linux, missing or mismatched root-owned components stop activation. The command stages verified files under `$state/releases/VERSION/` (`image.img`, `vmlinux`, `sbx-firecracker-helper`). Have the administrator independently verify the installed-byte digests and provision the Debian paths above and `/usr/local/libexec/sbx-firecracker-helper` under the existing host policy. Rerun the same upgrade command. Never point the privileged helper at user-owned directories.

For Linux opt-in, an administrator must authorize the matching signed release envelope for the root helper. Verify the envelope against the approved release pin before installing it. The helper accepts only this fixed local file under its configured image directory. With the default policy, use the following command on the intended Linux node.

```sh
sudo install -o root -g root -m 0600 "release-linux-$arch.json" /var/lib/hybridbox/images/toolchains.json
```

Use `hbx create dev --egress offline --node NODE --toolchains`. Without the flag, the guest boots with its base alone. Mac uses the enrolled release key. Both runtimes cache by raw SHA-256 under node-owned state. Firecracker hardlinks the immutable file into each jail and sets the drive read-only. VZ exports just its directory with writable disabled and opens a read-only loop device. Both use ext4 with `ro,noload,nodev,nosuid`. Type A exports only `/workspace`.

Before release, boot two opted-in guests and one base-only guest on each platform. Check that only the first opted-in boot downloads the layer, then restart both guests and restore a workspace snapshot. In each opted-in guest run the following checks.

```sh
findmnt -M /opt/toolchains -t ext4 -O ro,nodev,nosuid
findmnt -M /workspace
test ! -w /opt/toolchains
. /etc/profile.d/hbx-toolchains.sh
python3 -c 'import ssl'
uv --version
node --version
go version
rustc --version
cargo --version
gcc --version
pkg-config --modversion openssl
```
