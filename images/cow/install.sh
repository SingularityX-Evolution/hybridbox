#!/bin/sh
# Apply to a mounted, clean image before hashing and publishing it.
set -eu
base=${1-${SBX_ROOTFS_STAGE:-}}
: "${base:?mounted guest root required}"
test "$base" != /
mountpoint -q "$base"
test -f "$base/etc/systemd/system/sbx-workspace.service"
here=$(dirname "$0")
install -m755 "$here/hybridbox-init" "$base/sbin/hybridbox-init"
install -m755 "$here/hybridbox-seed" "$base/usr/local/sbin/hybridbox-seed"
install -m644 "$here/hybridbox-seed.service" "$base/etc/systemd/system/"
sed -i '\|^/dev/vda |d' "$base/etc/fstab"
sed -i 's/chown sbx /chown sbx:sbx /' "$base/etc/systemd/system/sbx-workspace.service"
systemctl --root="$base" enable hybridbox-seed.service ssh.service
if [ -f "$base/lib/systemd/system/ssh.socket" ] || [ -f "$base/usr/lib/systemd/system/ssh.socket" ]; then
    systemctl --root="$base" disable ssh.socket
fi
