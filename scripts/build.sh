#!/bin/sh
# Build only; never installs services or starts a VM.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
umask 077
python3 - "$root" <<'PY'
import os, re, shutil, sys
minimum = os.environ.get("SBX_BUILD_MIN_FREE_GB", "20")
if not re.fullmatch(r"[1-9][0-9]*", minimum):
    raise SystemExit("SBX_BUILD_MIN_FREE_GB must be a positive integer")
if shutil.disk_usage(sys.argv[1]).free < int(minimum) * 1024**3:
    raise SystemExit(f"build refused: less than {minimum} GiB free")
PY
test "$(scripts/go env GOVERSION)" = go1.27.2 || {
  echo "fixed Go 1.27.2 is required; run scripts/bootstrap.py" >&2
  exit 1
}
scripts/go mod verify
mkdir -p bin
# Client version stamped into hbx; falls back to "dev" outside a git checkout.
hbx_version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
build_one() {
  target_os=$1 target_arch=$2 command=$3
  shift 3
  destination="bin/$target_os-$target_arch"
  output=$command
  if [ "$target_os" = windows ]; then
    output="$command.exe"
  fi
  mkdir -p "$destination"
  echo "build $target_os/$target_arch $output"
  # Rename only a complete executable, preserving an older binary on failure.
  # Remaining arguments are extra go build flags (for example -ldflags).
  GOOS="$target_os" GOARCH="$target_arch" CGO_ENABLED=0 scripts/go build \
    -mod=readonly -trimpath "$@" -o "$destination/.$output.new" "./cmd/$command"
  mv "$destination/.$output.new" "$destination/$output"
}
build_hbx() {
  check_hbx_deps "$1" "$2"
  build_one "$1" "$2" hbx -ldflags "-X main.version=$hbx_version"
}
# Dependency gate for the lightweight client (mirrors cmd/hbx
# TestDependencyPurity): hbx must never link server, node-host or runtime
# packages, and the Windows build must not link internal/guest either.
hbx_module=github.com/SingularityX-Evolution/hybridbox
hbx_forbidden='control agent runtime onboarding hoststorage devidp websso'
# hbx_has_line LIST LINE: exact whole-line match (grep -Fqx). Returns 0 when
# LINE is present and 1 when absent; any grep failure (status >= 2) aborts.
hbx_has_line() {
  status=0
  printf '%s\n' "$1" | grep -Fqx -- "$2" || status=$?
  case $status in
    0) return 0 ;;
    1) return 1 ;;
    *)
      echo "hbx dependency gate: grep failed with status $status" >&2
      exit 1
      ;;
  esac
}
check_hbx_deps() {
  target_os=$1 target_arch=$2
  forbidden=$hbx_forbidden
  if [ "$target_os" = windows ]; then
    forbidden="$forbidden guest"
  fi
  if ! deps=$(GOOS="$target_os" GOARCH="$target_arch" CGO_ENABLED=0 scripts/go list \
    -mod=readonly -deps ./cmd/hbx); then
    echo "hbx dependency gate: go list failed for $target_os/$target_arch" >&2
    exit 1
  fi
  for required in cmd/hbx internal/client internal/transport; do
    if ! hbx_has_line "$deps" "$hbx_module/$required"; then
      echo "hbx dependency gate: incomplete listing for $target_os/$target_arch (missing $hbx_module/$required)" >&2
      exit 1
    fi
  done
  # Reduce each project package to its top-level internal package, so a
  # subpackage such as internal/runtime/vz matches internal/runtime exactly.
  # sed is the last command of the pipeline, so its status is checked here
  # (exact whole-line matching needs no sort).
  if ! roots=$(printf '%s\n' "$deps" | sed -n "s#^\\($hbx_module/internal/[^/][^/]*\\).*\$#\\1#p"); then
    echo "hbx dependency gate: sed failed for $target_os/$target_arch" >&2
    exit 1
  fi
  violations=
  for package in $forbidden; do
    if hbx_has_line "$roots" "$hbx_module/internal/$package"; then
      violations="$violations $hbx_module/internal/$package"
    fi
  done
  if [ -n "$violations" ]; then
    echo "hbx dependency gate: forbidden packages for $target_os/$target_arch:$violations" >&2
    exit 1
  fi
  echo "hbx dependency gate ok $target_os/$target_arch"
}
for target in darwin-arm64 linux-arm64 linux-amd64; do
  target_os=${target%-*} target_arch=${target#*-}
  build_one "$target_os" "$target_arch" sbx
  build_one "$target_os" "$target_arch" sbx-relay
  build_hbx "$target_os" "$target_arch"
  if [ "$target_os" = linux ]; then
    build_one "$target_os" "$target_arch" sbx-host-helper
    build_one "$target_os" "$target_arch" sbx-guest-helper
  else
    build_one "$target_os" "$target_arch" sbx-runtime-smoke
  fi
done
# The lightweight client is the only Windows artifact: server, relay and node
# helpers stay POSIX-only.
build_hbx windows amd64
python3 - "$root" "$hbx_version" <<'PY'
import hashlib, json, os, pathlib, platform, subprocess, sys
from datetime import datetime, timezone
root = pathlib.Path(sys.argv[1])
native_os = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
native_arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
aliases = {
    "sbx-guest-helper-linux-arm64": "linux-arm64/sbx-guest-helper",
    "sbx-guest-helper-linux-amd64": "linux-amd64/sbx-guest-helper",
    "sbx-host-helper-linux-arm64": "linux-arm64/sbx-host-helper",
    "sbx-host-helper-linux-amd64": "linux-amd64/sbx-host-helper",
}
if native_os and native_arch and (root / "bin" / f"{native_os}-{native_arch}").exists():
    for name in ("sbx", "sbx-relay", "hbx"):
        aliases[name] = f"{native_os}-{native_arch}/{name}"
    if native_os == "darwin":
        aliases["sbx-runtime-smoke"] = f"{native_os}-{native_arch}/sbx-runtime-smoke"
for name, target in aliases.items():
    link = root / "bin" / f".{name}.{os.getpid()}.new"
    link.symlink_to(target)
    link.replace(root / "bin" / name)
files = {}
for target in ("darwin-arm64", "linux-arm64", "linux-amd64", "windows-amd64"):
    for p in sorted((root / "bin" / target).iterdir()):
        if p.name.startswith(".") or not p.is_file():
            continue
        with p.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        files[str(p.relative_to(root / "bin"))] = {"sha256": digest, "bytes": p.stat().st_size}
manifest = {
    "created_at": datetime.now(timezone.utc).isoformat(),
    "go": "go1.27.2",
    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
    "working_tree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root)),
    "go_mod_sha256": hashlib.sha256((root / "go.mod").read_bytes()).hexdigest(),
    "go_sum_sha256": hashlib.sha256((root / "go.sum").read_bytes()).hexdigest(),
    "hbx_version": sys.argv[2],
    "aliases": aliases,
    "files": files,
}
expected_hbx = [f"{t}/hbx" for t in ("darwin-arm64", "linux-arm64", "linux-amd64")] + ["windows-amd64/hbx.exe"]
missing_hbx = [name for name in expected_hbx if name not in files]
if missing_hbx:
    raise SystemExit(f"build incomplete; missing hbx artifacts: {missing_hbx}")
temporary = root / "bin" / ".manifest.json.new"
temporary.write_text(json.dumps(manifest, indent=2) + "\n")
temporary.replace(root / "bin" / "manifest.json")
print("build complete; binaries and checksums: bin/manifest.json")
PY
