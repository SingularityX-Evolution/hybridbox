#!/bin/bash
# Native Linux kernel build; source tarball is pinned in manifest.json.
set -euo pipefail
[ "$#" = 2 ] || { echo 'usage: SOURCE.tar.xz NEW_OUTPUT_DIRECTORY' >&2; exit 2; }
[ "$(uname -s)" = Linux ] || exit 2
src=$(realpath "$1"); out=$(realpath -m "$2"); [ ! -e "$out" ]
python3 - "$src" "$(dirname "$0")/manifest.json" <<'PY'
import hashlib,json,sys
assert hashlib.file_digest(open(sys.argv[1],'rb'),'sha256').hexdigest()==json.load(open(sys.argv[2]))['kernel']['sha256']
PY
mkdir -p "$out/source"; tar -xJf "$src" -C "$out/source" --strip-components=1
cd "$out/source"
case "$(uname -m)" in x86_64) make x86_64_defconfig; artifact=vmlinux;; aarch64) make defconfig; artifact=arch/arm64/boot/Image;; *) exit 2;; esac
scripts/config --enable NAMESPACES --enable NET_NS --enable VSOCKETS --enable VIRTIO_VSOCKETS --enable OVERLAY_FS
scripts/config --enable VIRTIO_MMIO --enable VIRTIO_BLK --enable VIRTIO_NET --enable EXT4_FS --enable FUSE_FS --enable IP_PNP --enable DEVTMPFS --enable DEVTMPFS_MOUNT --enable SERIAL_8250_CONSOLE --enable SERIAL_AMBA_PL011_CONSOLE --disable MODULES
make olddefconfig
make -j2
cp "$artifact" "$out/vmlinux"
cp .config "$out/kernel.config"
sha256sum "$out/vmlinux" > "$out/SHA256SUMS"
