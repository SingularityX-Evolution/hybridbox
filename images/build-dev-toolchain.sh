#!/bin/bash
# Build a read-only golden developer & AI coding agent rootfs image on a
# dedicated native Linux image builder. No host packages are installed.
#
# Supports --dry-run / --print-plan on any host (no root or KVM required)
# to emit a deterministic JSON build plan for auditing and automated tests.
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
recipe="$script_dir/dev-toolchain.json"
manifest="$script_dir/manifest.json"

input=""
helper=""
output=""
arch=""
go_tarball=""
go_sha256=""
node_tarball=""
node_sha256=""
cow_hook=""
rootfs_size=""
dry_run=0
print_plan=0

usage() {
  cat <<'USAGE'
Usage:
  sudo images/build-dev-toolchain.sh \
    --input INPUT.img \
    --helper /path/to/sbx-guest-helper \
    --output NEW_OUTPUT_DIR \
    --go-tarball /path/to/go1.27.2.linux-<arch>.tar.gz \
    --go-sha256 <64-hex-sha256> \
    --node-tarball /path/to/node-v22.x.x-linux-<arch>.tar.xz \
    --node-sha256 <64-hex-sha256> \
    [--cow-hook /path/to/images/cow/install-guest-units.sh] \
    [--rootfs-size 8G]

Plan / dry-run mode (no root or Linux builder required):
  images/build-dev-toolchain.sh --dry-run [--print-plan] [--arch amd64|arm64] \
    [--recipe images/dev-toolchain.json] [--input INPUT.img] [--helper HELPER] \
    [--output OUT_DIR] [--go-tarball PATH --go-sha256 HEX] \
    [--node-tarball PATH --node-sha256 HEX] [--cow-hook PATH]
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --input)
      [ "$#" -ge 2 ] || { echo "missing value for --input" >&2; exit 2; }
      input=$2; shift 2 ;;
    --helper)
      [ "$#" -ge 2 ] || { echo "missing value for --helper" >&2; exit 2; }
      helper=$2; shift 2 ;;
    --output)
      [ "$#" -ge 2 ] || { echo "missing value for --output" >&2; exit 2; }
      output=$2; shift 2 ;;
    --arch)
      [ "$#" -ge 2 ] || { echo "missing value for --arch" >&2; exit 2; }
      arch=$2; shift 2 ;;
    --recipe)
      [ "$#" -ge 2 ] || { echo "missing value for --recipe" >&2; exit 2; }
      recipe=$2; shift 2 ;;
    --go-tarball)
      [ "$#" -ge 2 ] || { echo "missing value for --go-tarball" >&2; exit 2; }
      go_tarball=$2; shift 2 ;;
    --go-sha256)
      [ "$#" -ge 2 ] || { echo "missing value for --go-sha256" >&2; exit 2; }
      go_sha256=$2; shift 2 ;;
    --node-tarball)
      [ "$#" -ge 2 ] || { echo "missing value for --node-tarball" >&2; exit 2; }
      node_tarball=$2; shift 2 ;;
    --node-sha256)
      [ "$#" -ge 2 ] || { echo "missing value for --node-sha256" >&2; exit 2; }
      node_sha256=$2; shift 2 ;;
    --cow-hook)
      [ "$#" -ge 2 ] || { echo "missing value for --cow-hook" >&2; exit 2; }
      cow_hook=$2; shift 2 ;;
    --rootfs-size)
      [ "$#" -ge 2 ] || { echo "missing value for --rootfs-size" >&2; exit 2; }
      rootfs_size=$2; shift 2 ;;
    --dry-run)
      dry_run=1; shift ;;
    --print-plan)
      print_plan=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

[ -f "$recipe" ] || { echo "recipe not found: $recipe" >&2; exit 1; }
[ -f "$manifest" ] || { echo "base manifest not found: $manifest" >&2; exit 1; }

if [ -z "$arch" ]; then
  case "$(uname -m)" in
    aarch64|arm64) arch="arm64" ;;
    x86_64|amd64) arch="amd64" ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 2 ;;
  esac
else
  case "$arch" in
    arm64|amd64) ;;
    *) echo "invalid --arch (expected arm64 or amd64): $arch" >&2; exit 2 ;;
  esac
fi

if [ -n "$go_sha256" ] && ! printf '%s' "$go_sha256" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "invalid --go-sha256: expected 64 lowercase hex characters" >&2
  exit 2
fi
if [ -n "$node_sha256" ] && ! printf '%s' "$node_sha256" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "invalid --node-sha256: expected 64 lowercase hex characters" >&2
  exit 2
fi

if [ -z "$cow_hook" ]; then
  for candidate in "cow/install-guest-units.sh" "cow/install.sh" "cow/hook.sh"; do
    if [ -x "$script_dir/$candidate" ]; then
      cow_hook="$script_dir/$candidate"
      break
    fi
  done
elif [ "$dry_run" -eq 0 ] && [ "$print_plan" -eq 0 ] && [ ! -x "$cow_hook" ]; then
  echo "configured --cow-hook is not executable: $cow_hook" >&2
  exit 1
fi

if [ -z "$rootfs_size" ]; then
  rootfs_size=$(python3 - "$recipe" <<'PY'
import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"{int(r['rootfs_size_gib'])}G")
PY
)
fi

if [ "$dry_run" -eq 1 ] || [ "$print_plan" -eq 1 ]; then
  python3 - "$recipe" "$manifest" "$arch" "$input" "$helper" "$output" \
    "$go_tarball" "$go_sha256" "$node_tarball" "$node_sha256" "$cow_hook" "$rootfs_size" <<'PY'
import json, pathlib, sys

(
    recipe_path,
    manifest_path,
    arch,
    input_img,
    helper_path,
    output_dir,
    go_tarball,
    go_sha256,
    node_tarball,
    node_sha256,
    cow_hook,
    rootfs_size,
) = sys.argv[1:]

recipe = json.loads(pathlib.Path(recipe_path).read_text(encoding="utf-8"))
manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))

if arch not in recipe.get("supported_arches", []):
    raise SystemExit(f"unsupported arch {arch} in recipe")

cow_hook_status = "detected" if cow_hook and pathlib.Path(cow_hook).is_file() else (
    "configured_missing" if cow_hook else "not_present_optional"
)

plan = {
    "mode": "dry-run",
    "recipe_id": recipe["id"],
    "recipe_version": recipe["recipe_version"],
    "distribution": recipe["distribution"],
    "arch": arch,
    "rootfs_size": rootfs_size,
    "base_image": {
        "input": input_img or "<required-for-build>",
        "expected_sha256": manifest["images"][arch]["sha256"],
        "source_url": manifest["images"][arch]["url"],
    },
    "user": recipe["user"],
    "mounts": recipe["mounts"],
    "apt_packages": recipe["apt_packages"],
    "toolchains": {
        "python": recipe["toolchains"]["python"],
        "go": {
            "version": recipe["toolchains"]["go"]["version"],
            "install_dir": recipe["toolchains"]["go"]["install_dir"],
            "tarball": go_tarball or "<required-for-build>",
            "sha256": go_sha256 or "<required-for-build>",
        },
        "node": {
            "version": recipe["toolchains"]["node"]["version"],
            "major": recipe["toolchains"]["node"]["major"],
            "install_dir": recipe["toolchains"]["node"]["install_dir"],
            "tarball": node_tarball or "<required-for-build>",
            "sha256": node_sha256 or "<required-for-build>",
        },
    },
    "guest_helper": {
        "source": helper_path or "<required-for-build>",
        "install_path": recipe["guest_helper"]["install_path"],
        "digest_path": recipe["guest_helper"]["digest_path"],
        "verify_native_elf": recipe["guest_helper"]["verify_native_elf"],
    },
    "juicefs": {
        "version": manifest["juicefs"]["version"],
        "expected_sha256": manifest["juicefs"][arch]["sha256"],
        "install_path": recipe["juicefs"]["install_path"],
    },
    "cow_hook": {
        "path": cow_hook or None,
        "status": cow_hook_status,
        "optional": recipe["cow_hook"]["optional"],
    },
    "output_dir": output_dir or "<required-for-build>",
    "steps": [
        "verify_input_cloud_image_sha256",
        "verify_native_elf_guest_helper",
        "verify_pinned_go_and_node_tarballs",
        "fetch_pinned_juicefs_archive",
        "convert_qcow2_to_ext4_rootfs",
        "install_apt_packages_and_python312",
        "install_go_and_node_toolchains",
        "configure_non_root_sbx_user_and_ssh",
        "configure_workspace_and_tmpfs_secrets_mounts",
        "preinstall_verified_guest_helper_and_digest",
        "invoke_optional_cow_guest_hook",
        "scrub_host_keys_and_machine_id",
        "record_packages_lock_and_sha256sums",
    ],
    "security_invariants": recipe["security_invariants"],
}
print(json.dumps(plan, indent=2))
PY
  exit 0
fi

[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
  echo "Linux root image builder required (use --dry-run or --print-plan to inspect plan)" >&2
  exit 1
}

[ -n "$input" ] && [ -n "$helper" ] && [ -n "$output" ] || {
  echo "real build requires --input, --helper, and --output" >&2
  usage >&2
  exit 2
}
[ -n "$go_tarball" ] && [ -n "$go_sha256" ] || {
  echo "real build requires pinned --go-tarball and --go-sha256" >&2
  exit 2
}
[ -n "$node_tarball" ] && [ -n "$node_sha256" ] || {
  echo "real build requires pinned --node-tarball and --node-sha256" >&2
  exit 2
}

input=$(realpath "$input")
helper=$(realpath "$helper")
go_tarball=$(realpath "$go_tarball")
node_tarball=$(realpath "$node_tarball")
out=$(realpath -m "$output")
[ ! -e "$out" ] || { echo "output must not exist: $out" >&2; exit 1; }

for tool in qemu-img losetup mount umount rsync chroot mkfs.ext4 python3 tar sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing required builder tool: $tool" >&2; exit 1; }
done

python3 - "$input" "$manifest" "$arch" "$helper" "$go_tarball" "$go_sha256" "$node_tarball" "$node_sha256" <<'PY'
import hashlib, json, sys

input_img, manifest_path, arch, helper, go_tb, go_sha, node_tb, node_sha = sys.argv[1:]
m = json.load(open(manifest_path, encoding="utf-8"))

def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

assert sha256_file(input_img) == m["images"][arch]["sha256"], "input image SHA mismatch"
with open(helper, "rb") as f:
    header = f.read(20)
assert header[:4] == b"\x7fELF" and int.from_bytes(header[18:20], "little") == {"arm64": 183, "amd64": 62}[arch], (
    "helper must be a native Linux ELF matching host architecture"
)
assert sha256_file(go_tb) == go_sha, "Go toolchain tarball SHA mismatch"
assert sha256_file(node_tb) == node_sha, "Node.js toolchain tarball SHA mismatch"
PY

mkdir -m 700 -p "$out"
stage=$(mktemp -d -p "$out")
loop=""
python3 "$script_dir/fetch.py" "juicefs-$arch" "$out/juicefs.tar.gz"

cleanup() {
  mountpoint -q "$stage/root/proc" && umount "$stage/root/proc" || true
  mountpoint -q "$stage/root/dev" && umount -R "$stage/root/dev" || true
  mountpoint -q "$stage/root" && umount "$stage/root" || true
  mountpoint -q "$stage/source" && umount "$stage/source" || true
  [ -z "$loop" ] || losetup -d "$loop" || true
}
trap cleanup EXIT

mkdir "$stage/source" "$stage/root"
qemu-img convert -f qcow2 -O raw "$input" "$stage/source.raw"
loop=$(losetup --find --show --partscan "$stage/source.raw")
mount -o ro "${loop}p1" "$stage/source"

truncate -s "$rootfs_size" "$out/rootfs.ext4"
mkfs.ext4 -F "$out/rootfs.ext4"
mount -o loop "$out/rootfs.ext4" "$stage/root"
rsync -aHAX "$stage/source/" "$stage/root/"

mount --rbind /dev "$stage/root/dev"
mount --make-rslave "$stage/root/dev"
mount -t proc proc "$stage/root/proc"
cp -L /etc/resolv.conf "$stage/root/etc/resolv.conf"

# Prevent package installation from starting daemons on the builder host.
printf '#!/bin/sh\nexit 101\n' > "$stage/root/usr/sbin/policy-rc.d"
chmod 755 "$stage/root/usr/sbin/policy-rc.d"

apt_packages=$(python3 - "$recipe" <<'PY'
import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
print(" ".join(r["apt_packages"]))
PY
)

chroot "$stage/root" /bin/bash -se <<GUEST
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends $apt_packages
id sbx >/dev/null 2>&1 || useradd -m -u 1000 -s /bin/bash sbx
install -d -m 700 -o sbx -g sbx /home/sbx/.ssh
install -d -m 755 /etc/hybridbox /workspace /run/sbx-mounts
install -d -m 700 /run/sbx-secrets
printf 'sbx ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/sbx
chmod 440 /etc/sudoers.d/sbx
cat > /etc/fstab <<'FSTAB'
/dev/vda / ext4 defaults 0 1
/dev/vdb /workspace ext4 defaults,nodev,nosuid 0 2
tmpfs /run/sbx-secrets tmpfs mode=0700,uid=0,gid=0,size=16m,noexec,nosuid,nodev 0 0
tmpfs /run/sbx-mounts tmpfs mode=0755,uid=0,gid=0,size=8m,noexec,nosuid,nodev 0 0
FSTAB
systemctl disable cloud-init.service cloud-init-local.service cloud-config.service cloud-final.service || true
systemctl disable systemd-networkd-wait-online.service || true
systemctl enable ssh.service
printf '[Match]\nName=eth0\n[Network]\nAddress=172.30.0.2/30\nGateway=172.30.0.1\n' > /etc/systemd/network/10-sbx.network
systemctl enable systemd-networkd.service
printf 'PasswordAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/90-sbx.conf
apt-get clean
rm -f /usr/sbin/policy-rc.d
GUEST

# Install verified Go 1.27.2 toolchain.
rm -rf "$stage/root/usr/local/go"
tar -C "$stage/root/usr/local" -xzf "$go_tarball"
ln -sf /usr/local/go/bin/go "$stage/root/usr/local/bin/go"
ln -sf /usr/local/go/bin/gofmt "$stage/root/usr/local/bin/gofmt"

# Install verified Node.js 22 toolchain.
rm -rf "$stage/root/usr/local/lib/nodejs"
mkdir -p "$stage/root/usr/local/lib/nodejs"
tar -C "$stage/root/usr/local/lib/nodejs" --strip-components=1 -xJf "$node_tarball"
for bin in node npm npx; do
  ln -sf "/usr/local/lib/nodejs/bin/$bin" "$stage/root/usr/local/bin/$bin"
done

cat > "$stage/root/etc/profile.d/sbx-toolchain.sh" <<'PROFILE'
export PATH="/usr/local/go/bin:/usr/local/lib/nodejs/bin:/usr/local/bin:$PATH"
PROFILE
chmod 644 "$stage/root/etc/profile.d/sbx-toolchain.sh"

# Pre-install verified sbx-guest-helper and record its SHA-256 digest so first
# boot can verify digest identity without re-uploading over SSH.
install -m 755 "$helper" "$stage/root/usr/local/bin/sbx-guest-helper"
helper_sha=$(sha256sum "$helper" | awk '{print $1}')
printf '%s\n' "$helper_sha" > "$stage/root/etc/hybridbox/guest-helper.sha256"
chmod 644 "$stage/root/etc/hybridbox/guest-helper.sha256"

# Extract pinned JuiceFS binary.
python3 - "$out/juicefs.tar.gz" "$stage/root/usr/local/bin/juicefs" <<'PY'
import pathlib, shutil, sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    member = next(m for m in archive.getmembers() if m.name in ("juicefs", "./juicefs") and m.isfile())
    path = pathlib.Path(sys.argv[2])
    with archive.extractfile(member) as src, path.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    path.chmod(0o755)
PY

cat > "$stage/root/etc/systemd/system/sbx-workspace.service" <<'UNIT'
[Unit]
Description=Assign workspace ownership and prepare RAM-only secret directory
After=local-fs.target
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/bin/chown sbx:sbx /workspace
ExecStart=/bin/install -d -m 700 /run/sbx-secrets
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
chroot "$stage/root" systemctl enable sbx-workspace.service

# Optional pluggable hook for images/cow/ overlay/seed early boot units.
if [ -n "$cow_hook" ] && [ -x "$cow_hook" ]; then
  SBX_ROOTFS_STAGE="$stage/root" \
  SBX_ARCH="$arch" \
  SBX_RECIPE_FILE="$recipe" \
  SBX_OUTPUT_DIR="$out" \
    "$cow_hook"
fi

# Verify installed toolchains inside chroot and clear per-instance identities.
chroot "$stage/root" /bin/bash -se <<'VERIFY'
/usr/local/go/bin/go version
/usr/local/bin/node --version
python3 --version
git --version
rg --version
jq --version
rm -f /etc/ssh/ssh_host_* /etc/machine-id
printf '' > /etc/machine-id
VERIFY

chroot "$stage/root" dpkg-query -W > "$out/packages.lock"
cleanup
trap - EXIT
rm -rf -- "$stage"

sha256sum "$out/rootfs.ext4" "$helper" "$go_tarball" "$node_tarball" "$out/juicefs.tar.gz" > "$out/SHA256SUMS"
echo "Developer toolchain rootfs prepared in $out. Install root-owned image files and pin SHA256SUMS."
