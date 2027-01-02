#!/bin/bash
# Run only on a dedicated native Linux image builder. No host packages installed.
# Usage: sudo images/build-firecracker.sh INPUT.qcow2 HELPER OUTPUT_DIRECTORY [--with-juicefs]
set -euo pipefail
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || { echo 'Linux root image builder required' >&2; exit 1; }
if [[ $# != 3 && ( $# != 4 || ${4:-} != --with-juicefs ) ]]; then
    echo 'usage: INPUT.qcow2 HELPER OUTPUT_DIRECTORY [--with-juicefs]' >&2
    exit 2
fi
input=$(realpath "$1"); helper=$(realpath "$2"); out=$(realpath -m "$3")
[ ! -e "$out" ] || { echo 'output must not exist' >&2; exit 1; }
for tool in qemu-img losetup mount umount rsync chroot mkfs.ext4 python3; do command -v "$tool" >/dev/null; done
arch=$(uname -m); case "$arch" in aarch64) arch=arm64;; x86_64) arch=amd64;; *) exit 2;; esac
python3 - "$input" "$(dirname "$0")/manifest.json" "$arch" "$helper" <<'PY'
import hashlib,json,sys
m=json.load(open(sys.argv[2])); h=hashlib.file_digest(open(sys.argv[1],'rb'),'sha256').hexdigest()
assert h==m['lab_cloud_images'][sys.argv[3]]['sha256'],'input image SHA mismatch'
with open(sys.argv[4],'rb') as f: header=f.read(20)
assert header[:4]==b'\x7fELF' and int.from_bytes(header[18:20],'little')=={'arm64':183,'amd64':62}[sys.argv[3]],'helper must be a native Linux ELF'
PY
mkdir -m 700 -p "$out"; stage=$(mktemp -d -p "$out"); loop=''
artifacts=("$out/rootfs.ext4" "$helper")
if [[ ${4:-} == --with-juicefs ]]; then
    python3 "$(dirname "$0")/fetch.py" "juicefs-$arch" "$out/juicefs.tar.gz"
    artifacts+=("$out/juicefs.tar.gz")
fi
cleanup(){ mountpoint -q "$stage/root/proc" && umount "$stage/root/proc" || true; mountpoint -q "$stage/root/dev" && umount -R "$stage/root/dev" || true; mountpoint -q "$stage/root" && umount "$stage/root" || true; mountpoint -q "$stage/source" && umount "$stage/source" || true; [ -z "$loop" ] || losetup -d "$loop"; }
trap cleanup EXIT
mkdir "$stage/source" "$stage/root"
qemu-img convert -f qcow2 -O raw "$input" "$stage/source.raw"
loop=$(losetup --find --show --partscan "$stage/source.raw")
mount -o ro "${loop}p1" "$stage/source"
truncate -s 4G "$out/rootfs.ext4"; mkfs.ext4 -F "$out/rootfs.ext4"
mount -o loop "$out/rootfs.ext4" "$stage/root"
rsync -aHAX "$stage/source/" "$stage/root/"
# Native chroot is intentional: no qemu-user cross-architecture implicit execution.
mount --rbind /dev "$stage/root/dev"; mount --make-rslave "$stage/root/dev"
mount -t proc proc "$stage/root/proc"
cp -L /etc/resolv.conf "$stage/root/etc/resolv.conf"
# Package configuration must not start daemons on the image-builder host.
printf '#!/bin/sh\nexit 101\n' > "$stage/root/usr/sbin/policy-rc.d"
chmod 755 "$stage/root/usr/sbin/policy-rc.d"
chroot "$stage/root" /bin/bash -se <<'GUEST'
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends openssh-server rsync fuse3 ca-certificates sudo
id sbx >/dev/null 2>&1 || useradd -m -u 1000 -s /bin/bash sbx
install -d -m 700 -o sbx -g sbx /home/sbx/.ssh
install -d /etc/hybridbox /workspace
printf 'sbx ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/sbx
chmod 440 /etc/sudoers.d/sbx
printf '/dev/vda / ext4 defaults 0 1\n/dev/vdb /workspace ext4 defaults 0 2\n' > /etc/fstab
systemctl disable cloud-init.service cloud-init-local.service cloud-config.service cloud-final.service || true
systemctl disable systemd-networkd-wait-online.service || true
systemctl enable ssh.service
printf '[Match]\nName=eth0\n[Network]\nAddress=172.30.0.2/30\nGateway=172.30.0.1\n' > /etc/systemd/network/10-sbx.network
systemctl enable systemd-networkd.service
printf 'PasswordAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/90-sbx.conf
rm -f /etc/ssh/ssh_host_* /etc/machine-id
printf '' > /etc/machine-id
apt-get clean
rm -f /usr/sbin/policy-rc.d
GUEST
chroot "$stage/root" /usr/bin/python3 - < "$(dirname "$0")/prepare-locale.py"
install -m 755 "$helper" "$stage/root/usr/local/bin/sbx-guest-helper"
if [[ ${4:-} == --with-juicefs ]]; then
    python3 - "$out/juicefs.tar.gz" "$stage/root/usr/local/bin/juicefs" <<'PY'
import pathlib,shutil,sys,tarfile
with tarfile.open(sys.argv[1]) as archive:
    member=next(m for m in archive.getmembers() if m.name in ('juicefs','./juicefs') and m.isfile())
    path=pathlib.Path(sys.argv[2])
    with archive.extractfile(member) as src,path.open('wb') as dst: shutil.copyfileobj(src,dst)
    path.chmod(0o755)
PY
fi
cat > "$stage/root/etc/systemd/system/sbx-workspace.service" <<'GUEST'
[Unit]
Description=Assign workspace ownership after disk mount
After=local-fs.target
Before=ssh.service
[Service]
Type=oneshot
ExecStart=/bin/chown sbx:sbx /workspace
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
GUEST
chroot "$stage/root" systemctl enable sbx-workspace.service
chroot "$stage/root" dpkg-query -W > "$out/packages.lock"
cleanup; trap - EXIT
rm -rf -- "$stage"
sha256sum "${artifacts[@]}" > "$out/SHA256SUMS"
echo 'Rootfs prepared. Build kernel separately, install root-owned image files, and use their output hashes.'
