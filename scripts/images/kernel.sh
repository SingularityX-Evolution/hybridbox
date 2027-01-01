#!/bin/sh
set -eu
# Bookworm cloud-arm64 has built-in ext4. Require evidence for every other
# driver as well, and keep the dependency closure of modular drivers.
apt-get install -y --no-install-recommends initramfs-tools busybox systemd-boot-efi fdisk kmod
mkdir -p /etc/initramfs-tools/conf.d
printf 'MODULES=list\nCOMPRESS=gzip\n' > /etc/initramfs-tools/conf.d/hbx
apt-get install -y --no-install-recommends linux-image-cloud-arm64
set -- /lib/modules/*
test "$#" = 1
version=${1##*/}
config=/etc/hybridbox/kernel.config
cp "/boot/config-$version" "$config"
grep -qx 'CONFIG_EFI_STUB=y' "$config"
mods=/tmp/keep-modules
: > "$mods"
: > /etc/initramfs-tools/modules
while read -r option module; do
    if grep -qx "CONFIG_$option=y" "$config"; then continue; fi
    grep -qx "CONFIG_$option=m" "$config" || { echo "Missing CONFIG_$option" >&2; exit 1; }
    modprobe -S "$version" --show-depends "$module" >> "$mods"
    echo "$module" >> /etc/initramfs-tools/modules
done < /usr/local/sbin/vz-modules
cd "/lib/modules/$version"
awk '$1=="insmod" {sub(/^.*\/kernel\//, "./kernel/", $2); print $2}' "$mods" | sort -u > /tmp/keep
find ./kernel -type f | sort > /tmp/all
comm -23 /tmp/all /tmp/keep | xargs -r rm --
depmod "$version"
update-initramfs -u -k "$version"
rm "$mods" /tmp/keep /tmp/all
