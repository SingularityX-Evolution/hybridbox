#!/bin/sh
# Run in an isolated mount namespace on the native, disposable Linux runner.
set -eu
test "$(uname -s)" = Linux
test "$(id -u)" = 0
here=$(cd "$(dirname "$0")" && pwd)
arch=$1
work=$2
case "$(uname -m)/$arch" in x86_64/amd64|aarch64/arm64) ;; *) exit 2 ;; esac
tmp=$(mktemp -d)
root=$tmp/root
esp=$tmp/esp
mkdir "$root" "$esp"
cleanup() {
    for path in "$root/opt/toolchains" "$root/proc" "$root/dev" "$root/tmp" "$root" "$esp"; do
        if mountpoint -q "$path"; then umount "$path" || exit 1; fi
    done
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT HUP TERM

: > "$work/verified-$arch.tsv"
unpack() {
    (cd "$work/$1" && sha256sum -c SHA256SUMS)
    zstd -qd --sparse "$work/$1/$2.zst" -o "$tmp/$2"
    (cd "$tmp" && sha256sum -c "$work/$1/SHA256SUMS.raw")
    printf '%s\t%s\t%s\t%s\n' "$2.zst" "$(cut -d ' ' -f1 "$work/$1/SHA256SUMS")" \
        "$(stat -c %s "$tmp/$2")" "$(cut -d ' ' -f1 "$work/$1/SHA256SUMS.raw")" >> "$work/verified-$arch.tsv"
}
check_base() {
    test -L "$root/etc/systemd/system/ssh.service.requires/hbx-seed-init.service"
    test -x "$root/usr/local/sbin/hbx-seed-init"
    test ! -e "$root/usr/bin/cloud-init"
    test ! -e "$root/usr/bin/python3"
    if grep -Eq '^(cloud-init|python3([.][0-9]+)?(-minimal)?)[[:space:]]' "$work/$1/packages.lock"; then exit 1; fi
    chroot "$root" /usr/bin/ldd --version | grep -i 'glibc'
    grep -qx "$1" "$root/etc/hybridbox/platform"
}
fc=rootfs-linux-$arch.ext4
kernel=vmlinux-linux-$arch
tools=toolchains-linux-$arch.ext4
budget=104857600
bytes=$(( $(stat -c %s "$work/firecracker/$fc.zst") + $(stat -c %s "$work/kernel/$kernel.zst") ))
echo "Linux $arch rootfs + kernel: $bytes bytes (limit < $budget)"
test "$bytes" -lt "$budget"
echo "The image budget excludes hbx, guest and host helpers and optional tools. Mac enrollment also downloads Lima."
unpack kernel "$kernel"
for option in EXT4_FS BLK_DEV_LOOP VIRTIO_BLK VIRTIO_MMIO VIRTIO_NET; do
    grep -qx "CONFIG_$option=y" "$work/kernel/kernel.config"
done
unpack firecracker "$fc"
unpack toolchains "$tools"
e2fsck -fn "$tmp/$fc"
e2fsck -fn "$tmp/$tools"
mount -t ext4 -o loop,ro,noload,nodev,nosuid "$tmp/$fc" "$root"
check_base firecracker
test -x "$root/usr/local/bin/sbx-guest-helper"
mount -t tmpfs tmpfs "$root/tmp"
mount --bind /dev "$root/dev"
mount -t proc proc "$root/proc"
mount -t ext4 -o loop,ro,noload,nodev,nosuid "$tmp/$tools" "$root/opt/toolchains"
chroot "$root" /usr/bin/env -i HOME=/tmp PATH=/usr/bin:/bin HBX_CHECK_MOUNT=1 /bin/sh -s < "$here/smoke-tools.sh"
umount "$root/opt/toolchains" "$root/proc" "$root/dev" "$root/tmp" "$root"
if [ "$arch" != arm64 ]; then exit 0; fi

vz=debian-slim-arm64.img
bytes=$(stat -c %s "$work/macvz/$vz.zst")
echo "Mac VZ image: $bytes bytes (limit < $budget)"
test "$bytes" -lt "$budget"
unpack macvz "$vz"
sfdisk --verify "$tmp/$vz"
sfdisk --json "$tmp/$vz" | jq -e '.partitiontable | .label == "gpt" and
    (.partitions | length == 2) and .partitions[0].start == 2048 and
    (.partitions[0].type | ascii_upcase) == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" and .partitions[1].start == 329728'
mount -t vfat -o loop,ro,offset=1048576,sizelimit=167772160 "$tmp/$vz" "$esp"
for file in EFI/BOOT/BOOTAA64.EFI linux.efi; do test "$(head -c2 "$esp/$file")" = MZ; done
grep -q 'root=LABEL=hbx-root' "$esp/loader/entries/hbx.conf"
lsinitramfs "$esp/initrd" > "$tmp/initrd.list"
umount "$esp"
mount -t ext4 -o loop,ro,noload,nodev,nosuid,offset=168820736 "$tmp/$vz" "$root"
check_base macvz
test -L "$root/etc/systemd/system/multi-user.target.wants/hbx-lima.service"
config=$root/etc/hybridbox/kernel.config
grep -qx CONFIG_EFI_STUB=y "$config"
set -- "$root"/usr/lib/modules/*
test "$#" = 1
version=${1##*/}
while read -r option module; do
    if grep -qx "CONFIG_$option=y" "$config"; then continue; fi
    grep -qx "CONFIG_$option=m" "$config"
    file=$(modinfo -b "$root" -k "$version" -F filename "$module")
    test -s "$file"
    grep -Fq "/$version/kernel/${file#*/kernel/}" "$tmp/initrd.list" || { echo "Missing $module in initrd" >&2; exit 1; }
done < "$here/vz-modules"
