#!/bin/sh
set -eu
# Keep only the cloud kernel and the dependency closure for VZ devices.
apt-get install -y --no-install-recommends initramfs-tools systemd-boot-efi fdisk kmod
mkdir -p /etc/initramfs-tools/conf.d
printf 'MODULES=list\nCOMPRESS=gzip\n' > /etc/initramfs-tools/conf.d/hbx
printf 'virtio_pci\nvirtio_blk\next4\n' > /etc/initramfs-tools/modules
apt-get install -y --no-install-recommends linux-image-cloud-arm64
set -- /lib/modules/*
test "$#" = 1
version=${1##*/}
mods=/tmp/keep-modules
: > "$mods"
for module in virtio_pci virtio_blk virtio_net virtio_console vmw_vsock_virtio_transport \
        virtiofs loop ext4 isofs vfat nls_cp437 nls_iso8859_1 fuse; do
    modprobe -S "$version" --show-depends "$module" >> "$mods"
done
cd "/lib/modules/$version"
awk '$1=="insmod" {sub(/^.*\/kernel\//, "./kernel/", $2); print $2}' "$mods" | sort -u > /tmp/keep
find ./kernel -type f | sort > /tmp/all
comm -23 /tmp/all /tmp/keep | xargs -r rm --
depmod "$version"
update-initramfs -u -k "$version"
rm "$mods" /tmp/keep /tmp/all
