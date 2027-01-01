#!/bin/sh
# Build a native, standalone Firecracker kernel. No initramfs is attached.
set -eu
arch=$1
out=$2
case "$(uname -s)/$(uname -m)/$arch" in
    Linux/x86_64/amd64)
        target=vmlinux
        artifact=vmlinux
        config_sha=153ca1b40f3312bfb40b7587b471ea548a915f98f480f0d0892a1537957a2147 ;;
    Linux/aarch64/arm64)
        target=Image
        artifact=arch/arm64/boot/Image
        config_sha=5c73202d00b5591ad987d9f808208a318e317fd32dbc17de613c5a93fabe2939 ;;
    *) exit 2 ;;
esac
test ! -e "$out"
manifest=$(dirname "$0")/../../images/manifest.json
url=$(jq -er .kernel.url "$manifest")
sha=$(jq -er .kernel.sha256 "$manifest")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' INT HUP TERM
config_url="https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.17.0/resources/guest_configs/microvm-kernel-ci-$(uname -m)-6.1.config"
curl -fLsS --retry 4 "$url" -o "$tmp/linux.tar.xz"
curl -fLsS --retry 4 "$config_url" -o "$tmp/config"
printf '%s  %s\n' "$sha" "$tmp/linux.tar.xz" "$config_sha" "$tmp/config" | sha256sum -c -
mkdir "$tmp/src"
tar -xJf "$tmp/linux.tar.xz" --strip-components=1 -C "$tmp/src"
export KBUILD_BUILD_USER=hbx KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP="Thu Jan 1 00:00:00 UTC 2026"
(
    cd "$tmp/src"
    # The runner uses Go names (amd64). Let Kbuild detect the native
    # architecture instead of looking for a nonexistent arch/amd64.
    unset ARCH
    cp ../config .config
    scripts/config --disable MODULES --disable DEBUG_INFO --enable DEBUG_INFO_NONE \
        --enable OVERLAY_FS --enable VIRTIO_MMIO_CMDLINE_DEVICES --enable BLK_DEV_LOOP
    make olddefconfig
    for option in EXT4_FS BLK_DEV_LOOP VIRTIO_BLK VIRTIO_MMIO VIRTIO_NET VIRTIO_VSOCKETS \
            FUSE_FS OVERLAY_FS IP_PNP DEVTMPFS DEVTMPFS_MOUNT; do
        grep -qx "CONFIG_$option=y" .config || { echo "Missing built-in CONFIG_$option" >&2; exit 1; }
    done
    make -j"$(nproc)" "$target"
    if [ "$arch" = amd64 ]; then strip --strip-debug "$artifact"; fi
)
mkdir "$out"
cp "$tmp/src/.config" "$out/kernel.config"
name=vmlinux-linux-$arch
cp "$tmp/src/$artifact" "$out/$name"
(cd "$out" && sha256sum "$name" > SHA256SUMS.raw && zstd -19 -T0 --rm "$name" && zstd -t "$name.zst" && sha256sum "$name.zst" > SHA256SUMS)
