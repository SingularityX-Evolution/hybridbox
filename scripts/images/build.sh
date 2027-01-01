#!/bin/sh
# Build on a disposable native Linux builder. Nothing is mounted on the host.
set -eu
umask 022
kind=$1
shift
dry=no
if [ "${1:-}" = --dry-run ]; then dry=yes; shift; fi
arch=${1:-}
out=${2:-}
case "$kind/$arch" in
    firecracker/amd64|firecracker/arm64) name=rootfs-linux-$arch.ext4; test "$#" = 3 ;;
    macvz/arm64) name=debian-slim-arm64.img; test "$#" = 2 ;;
    toolchains/amd64|toolchains/arm64) name=toolchains-linux-$arch.ext4; test "$#" = 2 ;;
    *) echo 'Expected [--dry-run] ARCH NEW_OUTPUT_DIR [FIRECRACKER_HELPER]' >&2; exit 2 ;;
esac
test -n "$out"
[ ! -e "$out" ] && [ ! -L "$out" ] || { echo "Output already exists: $out" >&2; exit 1; }
echo "$kind linux/$arch -> $out/$name.zst"
[ "$dry" = no ] || exit 0
test "$(uname -s)" = Linux && test "$(id -u)" = 0 || exit 1
case "$(hostname -s)" in vm11|vm21|vm22|vm24|mac-studio) exit 1 ;; esac
case "$(uname -m)/$arch" in x86_64/amd64|aarch64/arm64) ;; *) exit 1 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
parent=$(cd -- "$(dirname -- "$out")" && pwd -P)
out=$parent/$(basename -- "$out")
stage=$(mktemp -d "$parent/.stage.XXXXXX")
container=
cleanup() {
    if [ -n "$container" ]; then docker rm "$container" >/dev/null; fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1767225600}
export E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH
export TZ=UTC LC_ALL=C
mkdir -m 700 -- "$stage/out"
mkdir "$stage/context"
cp "$here"/Dockerfile "$here"/*.sh "$here"/*.service "$here"/hbx-seed-init "$here"/vz-modules "$stage/context/"
if [ "$kind" = firecracker ]; then
    test -f "$3"
    case "$arch" in amd64) machine=62 ;; arm64) machine=183 ;; esac
    test "$(od -An -tu2 -j18 -N2 "$3" | tr -d ' ')" = "$machine"
    install -m755 "$3" "$stage/context/sbx-guest-helper"
    cp "$here"/../../images/cow/hybridbox-init "$here"/../../images/cow/hybridbox-seed "$stage/context/"
fi
# Leave unset image arguments at their digest-pinned Dockerfile defaults.
set --
if [ -n "${BASE:-}" ]; then set -- "$@" --build-arg BASE; fi
if [ -n "${NODE:-}" ]; then set -- "$@" --build-arg NODE; fi
if [ -n "${UV:-}" ]; then set -- "$@" --build-arg UV; fi
docker build --platform "linux/$arch" --target "$kind" --iidfile "$stage/id" \
    --build-arg SOURCE_DATE_EPOCH --build-arg SNAPSHOT="${SNAPSHOT:-20260101T000000Z}" \
    "$@" "$stage/context"
container=$(docker create "$(cat "$stage/id")" /bin/true)
docker export -o "$stage/export.tar" "$container"
docker rm "$container" >/dev/null
container=
root=$stage/root
mkdir "$root"
tar --numeric-owner -xf "$stage/export.tar" -C "$root"
rm "$stage/export.tar"
mv "$root/packages.lock" "$stage/out/"
rm -f "$root/.dockerenv"
raw=$stage/$name
size=4G
label=hbx-root
uuid=604eeea0-0dc1-44b2-9cd7-8c10ab45db16
if [ "$kind" = toolchains ]; then
    root=$root/opt/toolchains
    label=hbx-tools
    uuid=77039d3f-e54c-4464-9d99-fb4b32df393d
elif [ "$kind" = macvz ]; then
    esp=$stage/esp
    mkdir -p "$esp/EFI/BOOT" "$esp/loader/entries"
    mv "$root/usr/lib/systemd/boot/efi/systemd-bootaa64.efi" "$esp/EFI/BOOT/BOOTAA64.EFI"
    mv "$root"/boot/vmlinuz-* "$esp/linux.efi"
    # ARM64 EFI needs an unwrapped PE kernel.
    if gzip -t "$esp/linux.efi" 2>/dev/null; then
        gzip -dc "$esp/linux.efi" > "$esp/Image"
        mv "$esp/Image" "$esp/linux.efi"
    fi
    test "$(head -c2 "$esp/linux.efi")" = MZ
    mv "$root"/boot/initrd.img-* "$esp/initrd"
    rm -f "$root"/boot/* "$root"/vmlinuz* "$root"/initrd.img*
    printf 'default hbx.conf\ntimeout 0\n' > "$esp/loader/loader.conf"
    printf '%s\n' 'title Hybridbox Debian Slim' 'linux /linux.efi' 'initrd /initrd' \
        'options root=LABEL=hbx-root rw rootwait quiet net.ifnames=0 console=hvc0' > "$esp/loader/entries/hbx.conf"
    truncate -s 160M "$stage/fat"
    mkfs.vfat --invariant -F32 "$stage/fat"
    find "$esp" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    mcopy -i "$stage/fat" -sm "$esp"/* ::
    size=4958M
fi
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
truncate -s "$size" "$stage/fs"
mkfs.ext4 -q -F -L "$label" -U "$uuid" \
    -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=2b81ee3a-a670-4535-9bc7-2950cac269a4 \
    -m 0 -d "$root" "$stage/fs"
e2fsck -fn "$stage/fs"
if [ "$kind" = macvz ]; then
    truncate -s 5G "$raw"
    printf 'label: gpt\nlabel-id: edf85e85-14de-44de-9e58-a6338a2ba2ce\nstart=2048,size=327680,type=U,uuid=d3288434-1ab5-442b-81a6-4249b69c7456\nstart=329728,size=10153984,type=L,uuid=723786bf-ba57-4587-a51b-119d3e6f01e7\n' | sfdisk "$raw"
    dd if="$stage/fat" of="$raw" bs=1M seek=1 conv=notrunc,sparse
    dd if="$stage/fs" of="$raw" bs=1M seek=161 conv=notrunc,sparse
else
    mv "$stage/fs" "$raw"
fi
(cd "$stage" && sha256sum "$name") > "$stage/out/SHA256SUMS.raw"
compressed=$stage/out/$name.zst
zstd -19 -T0 "$raw" -o "$compressed"
zstd -t "$compressed"
bytes=$(wc -c < "$compressed")
if [ "$kind" != toolchains ] && [ "$bytes" -ge 104857600 ]; then
    echo 'Compressed base must be smaller than 100 MiB' >&2
    exit 1
fi
(cd "$stage/out" && sha256sum "$name.zst" > SHA256SUMS)
# Publish in one rename. Never nest or replace a concurrent builder's output.
mv -nT -- "$stage/out" "$out"
test ! -d "$stage/out"
