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
python3 scripts/check_bds_deps.py scripts/go
mkdir -p bin
# Stamp all version-reporting components together. This falls back to "dev" outside a git checkout.
hbx_version=$(git describe --tags --match "v[0-9]*" --always --dirty 2>/dev/null || echo dev)
if [ -n "${HBX_RELEASE_TAG:-}" ]; then
  test "$hbx_version" = "$HBX_RELEASE_TAG" || { echo "release tag mismatch" >&2; exit 1; }
fi
built_files=""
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
  built_files="$built_files $target_os-$target_arch/$output"
}
build_hbx() {
  check_hbx_deps "$1" "$2"
  build_one "$1" "$2" hbx -ldflags "-X main.version=$hbx_version"
}
# Check the client-only graph on Unix and the default graph on Windows.
# Unix releases also include host commands, so build them without the tag.
hbx_module=github.com/SingularityX-Evolution/hybridbox
hbx_forbidden='control agent runtime onboarding hoststorage devidp websso guest snapshot warmpool bds'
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
  if [ "$target_os" = windows ]; then
    set --
  else
    set -- -tags hbx_client_only
  fi
  if ! deps=$(GOOS="$target_os" GOARCH="$target_arch" CGO_ENABLED=0 scripts/go list \
    -mod=readonly "$@" -deps ./cmd/hbx); then
    echo "hbx dependency gate: go list failed for $target_os/$target_arch" >&2
    exit 1
  fi
  for required in cmd/hbx internal/client internal/transport internal/protocol internal/egress internal/mcp; do
    if ! hbx_has_line "$deps" "$hbx_module/$required"; then
      echo "hbx dependency gate: incomplete listing for $target_os/$target_arch (missing $hbx_module/$required)" >&2
      exit 1
    fi
  done
  forbidden="modernc.org/sqlite github.com/jackc/pgx github.com/firecracker-microvm/firecracker-go-sdk"
  for package in $hbx_forbidden; do
    forbidden="$forbidden $hbx_module/internal/$package"
  done
  for dep in $deps; do
    for package in $forbidden; do
      case "$dep" in
        "$package"|"$package"/*)
          echo "hbx client dependency gate: forbidden package for $target_os/$target_arch: $dep" >&2
          exit 1 ;;
      esac
    done
  done
  echo "hbx dependency gate ok $target_os/$target_arch"
}
for target in darwin-arm64 linux-arm64 linux-amd64; do
  target_os=${target%-*} target_arch=${target#*-}
  build_one "$target_os" "$target_arch" sbx-relay
  build_hbx "$target_os" "$target_arch"
  if [ "$target_os" = linux ]; then
    build_one "$target_os" "$target_arch" sbx-host-helper -ldflags "-X main.version=$hbx_version"
    build_one "$target_os" "$target_arch" sbx-firecracker-helper -ldflags "-X main.version=$hbx_version"
    build_one "$target_os" "$target_arch" sbx-guest-helper -ldflags "-X main.version=$hbx_version"
  else
    build_one "$target_os" "$target_arch" sbx-runtime-smoke
  fi
done
# The lightweight client is the only Windows artifact: server, relay and node
# helpers stay POSIX-only.
build_hbx windows amd64
python3 - "$root" "$hbx_version" "$built_files" <<'PY'
import hashlib, json, os, pathlib, platform, subprocess, sys
from datetime import datetime, timezone
root = pathlib.Path(sys.argv[1])
native_os = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
native_arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
aliases = {
    "sbx-firecracker-helper-linux-arm64": "linux-arm64/sbx-firecracker-helper",
    "sbx-guest-helper-linux-arm64": "linux-arm64/sbx-guest-helper",
    "sbx-firecracker-helper-linux-amd64": "linux-amd64/sbx-firecracker-helper",
    "sbx-guest-helper-linux-amd64": "linux-amd64/sbx-guest-helper",
    "sbx-host-helper-linux-arm64": "linux-arm64/sbx-host-helper",
    "sbx-host-helper-linux-amd64": "linux-amd64/sbx-host-helper",
}
if native_os and native_arch and (root / "bin" / f"{native_os}-{native_arch}").exists():
    for name in ("sbx-relay", "hbx"):
        aliases[name] = f"{native_os}-{native_arch}/{name}"
    if native_os == "darwin":
        aliases["sbx-runtime-smoke"] = f"{native_os}-{native_arch}/sbx-runtime-smoke"
for name, target in aliases.items():
    link = root / "bin" / f".{name}.{os.getpid()}.new"
    link.symlink_to(target)
    link.replace(root / "bin" / name)
files = {}
# Only include outputs from this run, even when reusing a build directory.
for rel in sorted(sys.argv[3].split()):
    p = root / "bin" / rel
    with p.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    files[rel] = {"sha256": digest, "bytes": p.stat().st_size}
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
