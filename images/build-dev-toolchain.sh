#!/bin/bash
# Build a read-only golden developer & AI coding agent rootfs image on a
# dedicated native Linux image builder. No host packages are installed.
#
# Supports --dry-run / --print-plan / --verify-inputs on any host (no root or
# KVM required) to validate the recipe, emit a deterministic JSON build plan,
# and exercise real input checksum/ELF verification without modifying disk.
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
recipe="$script_dir/dev-toolchain.json"
manifest="$script_dir/manifest.json"

input=""
helper=""
output=""
arch=""
arch_explicit=0
go_tarball=""
go_sha256=""
node_tarball=""
node_sha256=""
cow_hook=""
cow_hook_explicit=0
rootfs_size=""
dry_run=0
print_plan=0
verify_inputs_only=0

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

Plan / dry-run / input-verification mode (no root or Linux builder required):
  images/build-dev-toolchain.sh --dry-run [--print-plan] [--arch amd64|arm64] \
    [--recipe images/dev-toolchain.json] [--input INPUT.img] [--helper HELPER] \
    [--output OUT_DIR] [--go-tarball PATH --go-sha256 HEX] \
    [--node-tarball PATH --node-sha256 HEX] [--cow-hook PATH]

  images/build-dev-toolchain.sh --verify-inputs --arch amd64|arm64 \
    [--recipe images/dev-toolchain.json] \
    --input INPUT.img --helper HELPER \
    --go-tarball PATH --go-sha256 HEX \
    --node-tarball PATH --node-sha256 HEX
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
      arch=$2; arch_explicit=1; shift 2 ;;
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
      cow_hook=$2; cow_hook_explicit=1; shift 2 ;;
    --rootfs-size)
      [ "$#" -ge 2 ] || { echo "missing value for --rootfs-size" >&2; exit 2; }
      rootfs_size=$2; shift 2 ;;
    --dry-run)
      dry_run=1; shift ;;
    --print-plan)
      print_plan=1; shift ;;
    --verify-inputs)
      verify_inputs_only=1; shift ;;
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

host_arch=""
case "$(uname -m)" in
  aarch64|arm64) host_arch="arm64" ;;
  x86_64|amd64) host_arch="amd64" ;;
  *) host_arch="unsupported" ;;
esac

if [ -z "$arch" ]; then
  if [ "$host_arch" = "unsupported" ]; then
    echo "unsupported host architecture: $(uname -m)" >&2
    exit 2
  fi
  arch="$host_arch"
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

# Validate and load ALL recipe fields once BEFORE any mount, write, or plan
# emission. Propagate parse/validation exit status explicitly (never swallow
# errors inside eval).
recipe_env=$(python3 - "$recipe" "$arch" <<'PY'
import json, pathlib, posixpath, re, shlex, sys

recipe_path, arch = sys.argv[1], sys.argv[2]

def fail(msg):
    sys.stderr.write(f"recipe validation failed: {msg}\n")
    sys.exit(2)

try:
    r = json.loads(pathlib.Path(recipe_path).read_text(encoding="utf-8"))
except Exception as exc:
    fail(f"cannot parse recipe JSON: {exc}")

if not isinstance(r, dict):
    fail("recipe root must be a JSON object")

supported_arches = r.get("supported_arches")
if not isinstance(supported_arches, list) or arch not in supported_arches:
    fail(f"architecture {arch!r} is not in recipe supported_arches {supported_arches!r}")

FORBIDDEN_INSTALL_DIRS = {
    "/", "/dev", "/proc", "/sys", "/usr", "/usr/local",
    "/usr/local/bin", "/usr/local/lib", "/usr/local/sbin",
    "/opt", "/etc", "/var", "/run", "/home", "/root", "/tmp",
}
SAFE_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")

def validate_install_dir(label, raw):
    if not isinstance(raw, str) or not raw.startswith("/") or raw.endswith("/"):
        fail(f"{label} must be a normalized absolute path without trailing slash: {raw!r}")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        fail(f"{label} contains whitespace or control characters: {raw!r}")
    if posixpath.normpath(raw) != raw:
        fail(f"{label} must not contain '..' or non-canonical segments: {raw!r}")
    if raw in FORBIDDEN_INSTALL_DIRS:
        fail(f"{label} cannot target system directory: {raw!r}")
    parts = [p for p in raw.split("/") if p]
    if any(p in (".", "..") or not SAFE_SEG_RE.match(p) for p in parts):
        fail(f"{label} contains unsafe path components: {raw!r}")
    # Restrict tool installation strictly to dedicated subdirectories under
    # /usr/local/ (excluding /usr/local/bin|/lib|/sbin roots) or /opt/<tool>.
    in_usr_local = raw.startswith("/usr/local/") and len(parts) >= 3
    in_opt = raw.startswith("/opt/") and len(parts) >= 2
    if not (in_usr_local or in_opt):
        fail(f"{label} must reside in a dedicated subdirectory under /usr/local/ or /opt/: {raw!r}")
    return raw

def validate_binary_path(label, raw):
    if not isinstance(raw, str) or not raw.startswith("/") or posixpath.normpath(raw) != raw:
        fail(f"{label} must be a normalized absolute file path: {raw!r}")
    if not (raw.startswith("/usr/local/bin/") or raw.startswith("/opt/")):
        fail(f"{label} must reside under /usr/local/bin/ or /opt/: {raw!r}")
    return raw

try:
    user = r["user"]
    mounts = r["mounts"]
    toolchains = r["toolchains"]
    gh = r["guest_helper"]
    jfs = r["juicefs"]
    cow = r["cow_hook"]
except KeyError as exc:
    fail(f"missing required recipe section: {exc}")

if mounts["rootfs"].get("path") != "/" or mounts["rootfs"].get("fstype") != "ext4":
    fail(f"unsupported rootfs mount (requires path='/' and fstype='ext4'): {mounts['rootfs']!r}")
if mounts["workspace"].get("path") != "/workspace" or mounts["workspace"].get("fstype") != "ext4":
    fail(f"unsupported workspace mount (requires path='/workspace' and fstype='ext4'): {mounts['workspace']!r}")

# Validate non-root user identity.
uname = user.get("name")
if not isinstance(uname, str) or not re.match(r"^[a-z_][a-z0-9_-]{0,31}\Z", uname) or uname == "root":
    fail(f"user.name must be a valid non-root username: {uname!r}")
uid = user.get("uid")
gid = user.get("gid")
if type(uid) is not int or type(gid) is not int or not (1 <= uid <= 65533) or not (1 <= gid <= 65533):
    fail(f"user uid/gid must be non-root integers in [1, 65533]: uid={uid!r}, gid={gid!r}")
if not isinstance(user.get("shell"), str) or not user["shell"].startswith("/"):
    fail(f"user.shell must be an absolute path: {user.get('shell')!r}")
if not isinstance(user.get("home"), str) or not user["home"].startswith("/home/"):
    fail(f"user.home must reside under /home/: {user.get('home')!r}")
if user.get("ssh_dir_mode") != "0700":
    fail(f"user.ssh_dir_mode must be '0700': {user.get('ssh_dir_mode')!r}")
if mounts["workspace"].get("owner") != f"{uname}:{uname}":
    fail(f"workspace.owner must match '{uname}:{uname}', got {mounts['workspace'].get('owner')!r}")

# Validate tmpfs mount paths, modes, and key-value option consistency (aligned
# with internal/guest/workload_linux.go). Duplicate or conflicting keys (e.g.
# two mode= tokens) are rejected, and normalized options are written back so
# both --print-plan and generated /etc/fstab emit the identical validated value.
def validate_tmpfs_mount(label, cfg, expected_path, expected_mode):
    if cfg.get("path") != expected_path:
        fail(f"{label}.path must be {expected_path!r}, got {cfg.get('path')!r}")
    if cfg.get("fstype") != "tmpfs":
        fail(f"{label}.fstype must be 'tmpfs', got {cfg.get('fstype')!r}")
    if cfg.get("mode") != expected_mode:
        fail(f"{label}.mode must be {expected_mode!r}, got {cfg.get('mode')!r}")
    raw_opts = cfg.get("options")
    if not isinstance(raw_opts, str) or not raw_opts.strip():
        fail(f"{label}.options must be a non-empty comma-separated string")
    parsed = {}
    for raw_tok in raw_opts.split(","):
        tok = raw_tok.strip()
        if not tok:
            fail(f"{label}.options contains empty mount option token: {raw_opts!r}")
        if any(ch.isspace() or ord(ch) < 32 for ch in tok):
            fail(f"{label}.options contains whitespace/control characters: {tok!r}")
        if "=" in tok:
            key, val = tok.split("=", 1)
            if not re.match(r"^[a-z][a-z0-9_]*\Z", key) or not re.match(r"^[A-Za-z0-9._-]+\Z", val):
                fail(f"{label}.options contains malformed key=value option: {tok!r}")
        else:
            key, val = tok, None
            if not re.match(r"^[a-z][a-z0-9_]*\Z", key):
                fail(f"{label}.options contains malformed flag option: {tok!r}")
        if key in parsed:
            fail(f"{label}.options contains duplicate or conflicting option key {key!r}: {raw_opts!r}")
        parsed[key] = val

    for flag_a, flag_b in (
        ("exec", "noexec"),
        ("suid", "nosuid"),
        ("dev", "nodev"),
        ("ro", "rw"),
        ("atime", "noatime"),
    ):
        if flag_a in parsed and flag_b in parsed:
            fail(f"{label}.options contains mutually exclusive flags {flag_a!r} and {flag_b!r}: {raw_opts!r}")

    if parsed.get("mode") != expected_mode:
        fail(f"{label}.options must set mode={expected_mode}, got {parsed.get('mode')!r}")
    if parsed.get("uid") != "0" or parsed.get("gid") != "0":
        fail(f"{label}.options must set uid=0 and gid=0: {raw_opts!r}")
    for req_flag in ("noexec", "nosuid", "nodev"):
        if req_flag not in parsed or parsed[req_flag] is not None:
            fail(f"{label}.options missing required tmpfs flag {req_flag!r}: {raw_opts!r}")

    cfg["options"] = ",".join(k if v is None else f"{k}={v}" for k, v in parsed.items())

validate_tmpfs_mount("mounts.secrets_tmpfs", mounts["secrets_tmpfs"], "/run/sbx-secrets", "0711")
validate_tmpfs_mount("mounts.mounts_tmpfs", mounts["mounts_tmpfs"], "/run/sbx-mounts", "0755")

# Validate toolchain version specifications.
go_ver = toolchains["go"].get("version")
if not isinstance(go_ver, str) or not re.match(r"^[0-9]+\.[0-9]+(\.[0-9]+)?\Z", go_ver):
    fail(f"invalid toolchains.go.version: {go_ver!r}")
node_major = toolchains["node"].get("major")
if type(node_major) is not int or node_major < 18:
    fail(f"invalid toolchains.node.major: {node_major!r}")
node_ver = toolchains["node"].get("version")
if not isinstance(node_ver, str) or not re.match(r"^[0-9]+\.([0-9]+|x)(\.([0-9]+|x))?\Z", node_ver):
    fail(f"invalid toolchains.node.version: {node_ver!r}")
if node_ver.split(".", 1)[0] != str(node_major):
    fail(f"toolchains.node.version ({node_ver!r}) does not match toolchains.node.major ({node_major})")
py_ver = toolchains["python"].get("version")
if not isinstance(py_ver, str) or not re.match(r"^[0-9]+\.[0-9]+\Z", py_ver):
    fail(f"invalid toolchains.python.version: {py_ver!r}")

go_dir = validate_install_dir("toolchains.go.install_dir", toolchains["go"].get("install_dir"))
node_dir = validate_install_dir("toolchains.node.install_dir", toolchains["node"].get("install_dir"))
if go_dir == node_dir or go_dir.startswith(node_dir + "/") or node_dir.startswith(go_dir + "/"):
    fail(f"toolchains.go.install_dir ({go_dir}) and toolchains.node.install_dir ({node_dir}) must not overlap")

helper_install = validate_binary_path("guest_helper.install_path", gh.get("install_path"))
juicefs_install = validate_binary_path("juicefs.install_path", jfs.get("install_path"))

def emit(name, value):
    print(f"{name}={shlex.quote(str(value))}")

emit("RECIPE_ROOTFS_SIZE", f"{int(r['rootfs_size_gib'])}G")
emit("RECIPE_USER_NAME", user["name"])
emit("RECIPE_USER_UID", int(user["uid"]))
emit("RECIPE_USER_GID", int(user["gid"]))
emit("RECIPE_USER_SHELL", user["shell"])
emit("RECIPE_USER_HOME", user["home"])
emit("RECIPE_USER_SSH_MODE", user["ssh_dir_mode"])

emit("RECIPE_ROOTFS_DEV", mounts["rootfs"]["device"])
emit("RECIPE_ROOTFS_FSTYPE", mounts["rootfs"]["fstype"])
emit("RECIPE_ROOTFS_OPTS", mounts["rootfs"]["options"])
emit("RECIPE_WS_DEV", mounts["workspace"]["device"])
emit("RECIPE_WS_PATH", mounts["workspace"]["path"])
emit("RECIPE_WS_FSTYPE", mounts["workspace"]["fstype"])
emit("RECIPE_WS_OPTS", mounts["workspace"]["options"])
emit("RECIPE_WS_OWNER", mounts["workspace"]["owner"])
emit("RECIPE_SECRETS_PATH", mounts["secrets_tmpfs"]["path"])
emit("RECIPE_SECRETS_FSTYPE", mounts["secrets_tmpfs"]["fstype"])
emit("RECIPE_SECRETS_MODE", mounts["secrets_tmpfs"]["mode"])
emit("RECIPE_SECRETS_OPTS", mounts["secrets_tmpfs"]["options"])
emit("RECIPE_MOUNTS_PATH", mounts["mounts_tmpfs"]["path"])
emit("RECIPE_MOUNTS_FSTYPE", mounts["mounts_tmpfs"]["fstype"])
emit("RECIPE_MOUNTS_MODE", mounts["mounts_tmpfs"]["mode"])
emit("RECIPE_MOUNTS_OPTS", mounts["mounts_tmpfs"]["options"])

emit("RECIPE_APT_PACKAGES", " ".join(r["apt_packages"]))
emit("RECIPE_PY_VERSION", toolchains["python"]["version"])
emit("RECIPE_GO_VERSION", toolchains["go"]["version"])
emit("RECIPE_GO_DIR", go_dir)
emit("RECIPE_GO_SYMLINKS", " ".join(toolchains["go"]["bin_symlinks"]))
emit("RECIPE_NODE_MAJOR", int(toolchains["node"]["major"]))
emit("RECIPE_NODE_DIR", node_dir)
emit("RECIPE_NODE_SYMLINKS", " ".join(toolchains["node"]["bin_symlinks"]))

emit("RECIPE_HELPER_PATH", helper_install)
emit("RECIPE_HELPER_DIGEST_PATH", gh["digest_path"])
emit("RECIPE_HELPER_MODE", gh["mode"])
emit("RECIPE_JUICEFS_PATH", juicefs_install)
emit("RECIPE_JUICEFS_MODE", jfs["mode"])
emit("RECIPE_COW_CANDIDATES", " ".join(cow["default_candidates"]))
emit("RECIPE_VALIDATED_JSON", json.dumps(r, separators=(",", ":")))
PY
)
eval "$recipe_env"

if [ -z "$rootfs_size" ]; then
  rootfs_size="$RECIPE_ROOTFS_SIZE"
fi

# Unified CoW hook resolution for both dry-run/print-plan and real builds:
# a hook is active only when it is a regular executable file. An explicitly
# requested --cow-hook that is missing or non-executable fails closed.
cow_hook_status="not_present_optional"
if [ "$cow_hook_explicit" -eq 1 ]; then
  if [ ! -f "$cow_hook" ] || [ ! -x "$cow_hook" ]; then
    echo "configured --cow-hook must be an existing executable regular file: $cow_hook" >&2
    exit 1
  fi
  cow_hook_status="enabled"
else
  for candidate in $RECIPE_COW_CANDIDATES; do
    cand_path="$script_dir/$candidate"
    if [ -f "$cand_path" ] && [ -x "$cand_path" ]; then
      cow_hook="$cand_path"
      cow_hook_status="enabled"
      break
    fi
  done
fi

verify_pinned_inputs() {
  python3 - "$input" "$manifest" "$arch" "$helper" "$go_tarball" "$go_sha256" "$node_tarball" "$node_sha256" <<'PY'
import hashlib, json, pathlib, sys

input_img, manifest_path, arch, helper_path, go_tb, go_sha, node_tb, node_sha = sys.argv[1:]

def fail(msg):
    sys.stderr.write(f"input verification failed: {msg}\n")
    sys.exit(1)

def sha256_file(path):
    p = pathlib.Path(path)
    if not p.is_file():
        fail(f"file not found: {path}")
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

m = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
if arch not in m.get("lab_cloud_images", {}):
    fail(f"architecture {arch!r} not present in base manifest")

expected_img_sha = m["lab_cloud_images"][arch]["sha256"]
actual_img_sha = sha256_file(input_img)
if actual_img_sha != expected_img_sha:
    fail(f"input image SHA-256 mismatch: expected {expected_img_sha}, got {actual_img_sha}")

helper_file = pathlib.Path(helper_path)
if not helper_file.is_file():
    fail(f"guest helper not found: {helper_path}")
with helper_file.open("rb") as f:
    header = f.read(20)
expected_machine = {"arm64": 183, "amd64": 62}.get(arch)
if len(header) < 20 or header[:4] != b"\x7fELF":
    fail("guest helper is not a Linux ELF binary")
actual_machine = int.from_bytes(header[18:20], "little")
if actual_machine != expected_machine:
    fail(f"guest helper ELF e_machine mismatch for {arch}: expected {expected_machine}, got {actual_machine}")

actual_go_sha = sha256_file(go_tb)
if actual_go_sha != go_sha:
    fail(f"Go toolchain tarball SHA-256 mismatch: expected {go_sha}, got {actual_go_sha}")

actual_node_sha = sha256_file(node_tb)
if actual_node_sha != node_sha:
    fail(f"Node.js toolchain tarball SHA-256 mismatch: expected {node_sha}, got {actual_node_sha}")
PY
}

if [ "$verify_inputs_only" -eq 1 ]; then
  [ -n "$input" ] && [ -n "$helper" ] && [ -n "$go_tarball" ] && [ -n "$go_sha256" ] && [ -n "$node_tarball" ] && [ -n "$node_sha256" ] || {
    echo "--verify-inputs requires --input, --helper, --go-tarball, --go-sha256, --node-tarball, --node-sha256" >&2
    exit 2
  }
  verify_pinned_inputs
  echo "inputs verified ok ($arch)"
  exit 0
fi

if [ "$dry_run" -eq 1 ] || [ "$print_plan" -eq 1 ]; then
  python3 - "$RECIPE_VALIDATED_JSON" "$manifest" "$arch" "$input" "$helper" "$output" \
    "$go_tarball" "$go_sha256" "$node_tarball" "$node_sha256" "$cow_hook" "$cow_hook_status" "$rootfs_size" <<'PY'
import json, pathlib, sys

(
    recipe_json,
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
    cow_hook_status,
    rootfs_size,
) = sys.argv[1:]

recipe = json.loads(recipe_json)
manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))

plan = {
    "mode": "dry-run",
    "recipe_id": recipe["id"],
    "recipe_version": recipe["recipe_version"],
    "distribution": recipe["distribution"],
    "arch": arch,
    "rootfs_size": rootfs_size,
    "base_image": {
        "input": input_img or "<required-for-build>",
        "expected_sha256": manifest["lab_cloud_images"][arch]["sha256"],
        "source_url": manifest["lab_cloud_images"][arch]["url"],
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
        "mode": recipe["guest_helper"]["mode"],
        "verify_native_elf": recipe["guest_helper"]["verify_native_elf"],
    },
    "juicefs": {
        "version": manifest["juicefs"]["version"],
        "expected_sha256": manifest["juicefs"][arch]["sha256"],
        "install_path": recipe["juicefs"]["install_path"],
        "mode": recipe["juicefs"]["mode"],
    },
    "cow_hook": {
        "path": cow_hook or None,
        "status": cow_hook_status,
        "optional": recipe["cow_hook"]["optional"],
        "require_executable": recipe["cow_hook"]["require_executable"],
        "contract": recipe["cow_hook"]["contract"],
    },
    "output_dir": output_dir or "<required-for-build>",
    "steps": [
        "validate_recipe_paths_and_fstypes",
        "verify_native_linux_root_and_host_arch",
        "verify_input_cloud_image_sha256",
        "verify_native_elf_guest_helper",
        "verify_pinned_go_and_node_tarballs",
        "fetch_pinned_juicefs_archive",
        "convert_qcow2_to_ext4_rootfs",
        "install_go_and_node_toolchains_before_host_bind_mounts",
        "install_apt_packages_and_python312",
        "configure_non_root_sbx_user_and_ssh",
        "configure_workspace_and_0711_tmpfs_secrets_mounts",
        "preinstall_verified_guest_helper_and_digest",
        "invoke_optional_cow_guest_hook",
        "verify_installed_versions_uid_gid_and_secret_mode",
        "scrub_host_keys_and_machine_id",
        "unmount_and_confirm_zero_submounts_before_staging_removal",
        "record_packages_lock_and_sha256sums",
    ],
    "security_invariants": recipe["security_invariants"],
}
print(json.dumps(plan, indent=2))
PY
  exit 0
fi

# Real build path: strict native Linux root + exact host architecture check.
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
  echo "Linux root image builder required (use --dry-run or --print-plan to inspect plan)" >&2
  exit 1
}

if [ "$host_arch" = "unsupported" ]; then
  echo "unsupported Linux host architecture: $(uname -m)" >&2
  exit 2
fi
if [ "$arch_explicit" -eq 1 ] && [ "$arch" != "$host_arch" ]; then
  echo "native Linux builder architecture mismatch: host is $host_arch, requested --arch $arch (cross-arch chroot is disallowed)" >&2
  exit 2
fi
arch="$host_arch"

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

for tool in qemu-img losetup mount umount mountpoint rsync chroot mkfs.ext4 python3 tar sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing required builder tool: $tool" >&2; exit 1; }
done

verify_pinned_inputs

mkdir -m 700 -p "$out"
stage=$(mktemp -d -p "$out")
loop=""
python3 "$script_dir/fetch.py" "juicefs-$arch" "$out/juicefs.tar.gz"

# Verify zero mountpoints remain at or beneath $stage using /proc/mounts.
verify_no_submounts() {
  python3 - "$stage" <<'PY'
import pathlib, sys

stage = pathlib.Path(sys.argv[1]).resolve()
prefix = str(stage) + "/"
remaining = []
mounts_file = pathlib.Path("/proc/mounts")
if not mounts_file.is_file():
    sys.stderr.write("cannot inspect /proc/mounts to confirm submount teardown\n")
    sys.exit(1)
for line in mounts_file.read_text(encoding="utf-8").splitlines():
    parts = line.split()
    if len(parts) < 2:
        continue
    mp = parts[1].replace("\\040", " ")
    if mp == str(stage) or mp.startswith(prefix):
        remaining.append(mp)
if remaining:
    sys.stderr.write(f"CRITICAL: active mounts remain under {stage}: {remaining}\n")
    sys.exit(1)
PY
}

# Confirm that a target directory inside $stage/root does not traverse symlinks
# outside $stage/root and does not already exist (no blind recursive rm -rf).
prepare_fresh_guest_install_dir() {
  local guest_rel_dir=$1
  python3 - "$stage/root" "$guest_rel_dir" <<'PY'
import os, pathlib, sys

root = pathlib.Path(sys.argv[1]).resolve()
rel = sys.argv[2].lstrip("/")
cur = root
for part in rel.split("/")[:-1]:
    cur = cur / part
    if cur.is_symlink():
        sys.stderr.write(f"refusing symlink ancestor in guest rootfs: {cur}\n")
        sys.exit(1)
    if not cur.exists():
        cur.mkdir(mode=0o755)
    elif not cur.is_dir():
        sys.stderr.write(f"non-directory ancestor in guest rootfs: {cur}\n")
        sys.exit(1)
target = root / rel
if target.exists() or target.is_symlink():
    sys.stderr.write(f"refusing to overwrite pre-existing guest install directory: {target}\n")
    sys.exit(1)
if not str(target.parent.resolve()).startswith(str(root) + os.sep):
    sys.stderr.write(f"install directory escapes guest rootfs: {target}\n")
    sys.exit(1)
PY
}

# Strict teardown: never ignore umount errors and never rm -rf $stage while
# any bind/proc/loop mount remains attached.
unmount_stage() {
  local rc=0
  if [ -d "$stage/root/proc" ] && mountpoint -q "$stage/root/proc"; then
    if ! umount "$stage/root/proc"; then
      echo "ERROR: failed to unmount $stage/root/proc" >&2
      rc=1
    fi
  fi
  if [ -d "$stage/root/dev" ] && mountpoint -q "$stage/root/dev"; then
    if ! umount -R "$stage/root/dev"; then
      echo "ERROR: failed to recursively unmount $stage/root/dev" >&2
      rc=1
    fi
  fi
  if [ -d "$stage/root" ] && mountpoint -q "$stage/root"; then
    if ! umount "$stage/root"; then
      echo "ERROR: failed to unmount $stage/root" >&2
      rc=1
    fi
  fi
  if [ -d "$stage/source" ] && mountpoint -q "$stage/source"; then
    if ! umount "$stage/source"; then
      echo "ERROR: failed to unmount $stage/source" >&2
      rc=1
    fi
  fi
  if ! verify_no_submounts; then
    rc=1
  fi
  if [ -n "$loop" ]; then
    if [ "$rc" -eq 0 ]; then
      if ! losetup -d "$loop"; then
        echo "ERROR: failed to detach loop device $loop" >&2
        rc=1
      else
        loop=""
      fi
    else
      echo "WARNING: skipping losetup -d $loop because active mounts remain under $stage" >&2
    fi
  fi
  return "$rc"
}

on_exit() {
  local orig_rc=$?
  if [ -n "${stage:-}" ] && [ -d "$stage" ]; then
    if ! unmount_stage; then
      echo "CRITICAL: refusing to delete staging directory $stage because unmount/cleanup did not complete cleanly; inspect mounts manually." >&2
      exit 1
    fi
  fi
  exit "$orig_rc"
}
trap on_exit EXIT

mkdir "$stage/source" "$stage/root"
qemu-img convert -f qcow2 -O raw "$input" "$stage/source.raw"
loop=$(losetup --find --show --partscan "$stage/source.raw")
mount -o ro "${loop}p1" "$stage/source"

truncate -s "$rootfs_size" "$out/rootfs.ext4"
mkfs.ext4 -F "$out/rootfs.ext4"
mount -o loop "$out/rootfs.ext4" "$stage/root"
rsync -aHAX "$stage/source/" "$stage/root/"

# Install verified Go and Node.js toolchains BEFORE bind-mounting host /dev or
# /proc, unpacking into isolated staging subdirectories and moving into fresh,
# non-preexisting validated install directories (zero recursive rm -rf on guest).
prepare_fresh_guest_install_dir "$RECIPE_GO_DIR"
mkdir "$stage/go-unpack"
tar -C "$stage/go-unpack" -xzf "$go_tarball"
python3 - "$stage/go-unpack" "${stage}/root${RECIPE_GO_DIR}" <<'PY'
import pathlib, shutil, sys
src_root = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
children = list(src_root.iterdir())
if len(children) == 1 and children[0].is_dir():
    shutil.move(str(children[0]), str(dst))
else:
    dst.mkdir(mode=0o755)
    for child in children:
        shutil.move(str(child), str(dst / child.name))
PY
for bin in $RECIPE_GO_SYMLINKS; do
  ln -sf "${RECIPE_GO_DIR}/bin/${bin}" "${stage}/root/usr/local/bin/${bin}"
done

prepare_fresh_guest_install_dir "$RECIPE_NODE_DIR"
mkdir "$stage/node-unpack"
tar -C "$stage/node-unpack" --strip-components=1 -xJf "$node_tarball"
mv "$stage/node-unpack" "${stage}/root${RECIPE_NODE_DIR}"
for bin in $RECIPE_NODE_SYMLINKS; do
  ln -sf "${RECIPE_NODE_DIR}/bin/${bin}" "${stage}/root/usr/local/bin/${bin}"
done

cat > "$stage/root/etc/profile.d/sbx-toolchain.sh" <<PROFILE
export PATH="${RECIPE_GO_DIR}/bin:${RECIPE_NODE_DIR}/bin:/usr/local/bin:\$PATH"
PROFILE
chmod 644 "$stage/root/etc/profile.d/sbx-toolchain.sh"

# Pre-install verified sbx-guest-helper and record its SHA-256 digest.
install -m "$RECIPE_HELPER_MODE" "$helper" "${stage}/root${RECIPE_HELPER_PATH}"
helper_sha=$(sha256sum "$helper" | awk '{print $1}')
install -d -m 755 "$stage/root/etc/hybridbox"
printf '%s\n' "$helper_sha" > "${stage}/root${RECIPE_HELPER_DIGEST_PATH}"
chmod 644 "${stage}/root${RECIPE_HELPER_DIGEST_PATH}"

# Extract pinned JuiceFS binary.
python3 - "$out/juicefs.tar.gz" "${stage}/root${RECIPE_JUICEFS_PATH}" "$RECIPE_JUICEFS_MODE" <<'PY'
import pathlib, shutil, sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    member = next((m for m in archive.getmembers() if m.name in ("juicefs", "./juicefs") and m.isfile()), None)
    if member is None:
        sys.stderr.write("juicefs binary not found in pinned archive\n")
        sys.exit(1)
    path = pathlib.Path(sys.argv[2])
    with archive.extractfile(member) as src, path.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    path.chmod(int(sys.argv[3], 8))
PY

mount --rbind /dev "$stage/root/dev"
mount --make-rslave "$stage/root/dev"
mount -t proc proc "$stage/root/proc"
cp -L /etc/resolv.conf "$stage/root/etc/resolv.conf"

# Prevent package installation from starting daemons on the builder host.
printf '#!/bin/sh\nexit 101\n' > "$stage/root/usr/sbin/policy-rc.d"
chmod 755 "$stage/root/usr/sbin/policy-rc.d"

chroot "$stage/root" /bin/bash -se \
  "$RECIPE_USER_NAME" "$RECIPE_USER_UID" "$RECIPE_USER_GID" "$RECIPE_USER_SHELL" "$RECIPE_USER_HOME" "$RECIPE_USER_SSH_MODE" \
  "$RECIPE_ROOTFS_DEV" "$RECIPE_ROOTFS_FSTYPE" "$RECIPE_ROOTFS_OPTS" \
  "$RECIPE_WS_DEV" "$RECIPE_WS_PATH" "$RECIPE_WS_FSTYPE" "$RECIPE_WS_OPTS" \
  "$RECIPE_SECRETS_PATH" "$RECIPE_SECRETS_FSTYPE" "$RECIPE_SECRETS_MODE" "$RECIPE_SECRETS_OPTS" \
  "$RECIPE_MOUNTS_PATH" "$RECIPE_MOUNTS_FSTYPE" "$RECIPE_MOUNTS_MODE" "$RECIPE_MOUNTS_OPTS" \
  "$RECIPE_APT_PACKAGES" <<'GUEST'
set -euo pipefail
user_name=$1 user_uid=$2 user_gid=$3 user_shell=$4 user_home=$5 ssh_mode=$6
rootfs_dev=$7 rootfs_fstype=$8 rootfs_opts=$9
ws_dev=${10} ws_path=${11} ws_fstype=${12} ws_opts=${13}
sec_path=${14} sec_fstype=${15} sec_mode=${16} sec_opts=${17}
mnt_path=${18} mnt_fstype=${19} mnt_mode=${20} mnt_opts=${21}
apt_pkgs=${22}

export DEBIAN_FRONTEND=noninteractive
apt-get update
# shellcheck disable=SC2086
apt-get install -y --no-install-recommends $apt_pkgs

if ! getent group "$user_name" >/dev/null 2>&1; then
  groupadd -g "$user_gid" "$user_name"
fi
if ! id "$user_name" >/dev/null 2>&1; then
  useradd -m -u "$user_uid" -g "$user_gid" -d "$user_home" -s "$user_shell" "$user_name"
fi
install -d -m "$ssh_mode" -o "$user_uid" -g "$user_gid" "$user_home/.ssh"
install -d -m 755 /etc/hybridbox "$ws_path"
install -d -m "$mnt_mode" -o 0 -g 0 "$mnt_path"
install -d -m "$sec_mode" -o 0 -g 0 "$sec_path"
printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$user_name" > "/etc/sudoers.d/$user_name"
chmod 440 "/etc/sudoers.d/$user_name"

cat > /etc/fstab <<FSTAB
${rootfs_dev} / ${rootfs_fstype} ${rootfs_opts} 0 1
${ws_dev} ${ws_path} ${ws_fstype} ${ws_opts} 0 2
tmpfs ${sec_path} ${sec_fstype} ${sec_opts} 0 0
tmpfs ${mnt_path} ${mnt_fstype} ${mnt_opts} 0 0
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

cat > "$stage/root/etc/systemd/system/sbx-workspace.service" <<UNIT
[Unit]
Description=Assign workspace ownership and prepare RAM-only secret directory
After=local-fs.target
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/bin/chown ${RECIPE_WS_OWNER} ${RECIPE_WS_PATH}
ExecStart=/bin/install -d -m ${RECIPE_SECRETS_MODE} -o 0 -g 0 ${RECIPE_SECRETS_PATH}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
chroot "$stage/root" systemctl enable sbx-workspace.service

# Optional pluggable hook for images/cow/ overlay/seed early boot units.
if [ "$cow_hook_status" = "enabled" ]; then
  SBX_ROOTFS_STAGE="$stage/root" \
  SBX_ARCH="$arch" \
  SBX_RECIPE_FILE="$recipe" \
  SBX_OUTPUT_DIR="$out" \
    "$cow_hook"
fi

chroot "$stage/root" /usr/bin/python3 - < "$script_dir/prepare-locale.py"

# Strictly verify installed user UID/GID, toolchain versions, and secret dir
# permissions against the recipe before finalizing.
chroot "$stage/root" /bin/bash -se \
  "$RECIPE_USER_NAME" "$RECIPE_USER_UID" "$RECIPE_USER_GID" \
  "$RECIPE_GO_DIR" "$RECIPE_GO_VERSION" \
  "$RECIPE_NODE_MAJOR" "$RECIPE_PY_VERSION" \
  "$RECIPE_SECRETS_PATH" "$RECIPE_SECRETS_MODE" <<'VERIFY'
set -euo pipefail
user_name=$1 expected_uid=$2 expected_gid=$3
go_dir=$4 expected_go=$5
expected_node_major=$6 expected_py=$7
sec_path=$8 expected_sec_mode=$9

actual_uid=$(id -u "$user_name")
actual_gid=$(id -g "$user_name")
if [ "$actual_uid" != "$expected_uid" ] || [ "$actual_gid" != "$expected_gid" ]; then
  echo "user $user_name UID:GID mismatch: expected ${expected_uid}:${expected_gid}, got ${actual_uid}:${actual_gid}" >&2
  exit 1
fi

go_out=$("${go_dir}/bin/go" version)
case "$go_out" in
  "go version go${expected_go} "*) ;;
  *) echo "Go version mismatch: expected go${expected_go}, got: $go_out" >&2; exit 1 ;;
esac

node_out=$(/usr/local/bin/node --version)
case "$node_out" in
  "v${expected_node_major}."*) ;;
  *) echo "Node.js major version mismatch: expected v${expected_node_major}.x, got: $node_out" >&2; exit 1 ;;
esac

py_out=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
if [ "$py_out" != "$expected_py" ]; then
  echo "Python version mismatch: expected ${expected_py}, got: ${py_out}" >&2
  exit 1
fi

actual_sec_mode=$(stat -c '%04a' "$sec_path")
if [ "$actual_sec_mode" != "$expected_sec_mode" ]; then
  echo "secret dir ${sec_path} mode mismatch: expected ${expected_sec_mode}, got ${actual_sec_mode}" >&2
  exit 1
fi

git --version >/dev/null
rg --version >/dev/null
jq --version >/dev/null

rm -f /etc/ssh/ssh_host_* /etc/machine-id
printf '' > /etc/machine-id
VERIFY

chroot "$stage/root" dpkg-query -W > "$out/packages.lock"

# Explicitly unmount and confirm zero active submounts BEFORE removing $stage
# or writing final checksums. Any unmount failure aborts non-zero and preserves
# $stage untouched to prevent damaging bound host filesystems.
if ! unmount_stage; then
  echo "CRITICAL: aborting build because staging submounts did not detach cleanly; staging preserved at $stage" >&2
  trap - EXIT
  exit 1
fi
trap - EXIT
rm -rf -- "$stage"

sha256sum "$out/rootfs.ext4" "$helper" "$go_tarball" "$node_tarball" "$out/juicefs.tar.gz" > "$out/SHA256SUMS"
echo "Developer toolchain rootfs prepared in $out. Install root-owned image files and pin SHA256SUMS."
