#!/bin/sh
# No VM operations. Real runtime acceptance has separate, explicit entrypoints.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
if [ -x "$root/.tools/go1.27.2/go/bin/go" ]; then
  go_bin="$root/scripts/go"
else
  export GOTOOLCHAIN=local
  go_bin="$(command -v go || true)"
  if [ -n "$go_bin" ] && [ "$("$go_bin" env GOVERSION)" != go1.27.2 ]; then
    gomodcache="$("$go_bin" env GOMODCACHE 2>/dev/null || true)"
    host_os="$("$go_bin" env GOHOSTOS 2>/dev/null || true)"
    host_arch="$("$go_bin" env GOHOSTARCH 2>/dev/null || true)"
    cached_go="$gomodcache/golang.org/toolchain@v0.0.1-go1.27.2.${host_os}-${host_arch}/bin/go"
    if [ -x "$cached_go" ]; then
      go_bin="$cached_go"
    fi
  fi
fi
test -n "$go_bin" && test "$("$go_bin" env GOVERSION)" = go1.27.2 || {
  echo "fixed Go 1.27.2 is required; run scripts/bootstrap.py" >&2
  exit 1
}
gofmt_bin="$("$go_bin" env GOROOT)/bin/gofmt"
if command -v rg >/dev/null 2>&1; then
  unformatted=$(rg --files -0 cmd internal -g '*.go' | xargs -0 "$gofmt_bin" -l)
else
  unformatted=$(find cmd internal -name '*.go' -print0 | xargs -0 "$gofmt_bin" -l)
fi
if [ -n "$unformatted" ]; then
  echo "gofmt required:" >&2
  echo "$unformatted" >&2
  exit 1
fi
for script in scripts/build.sh scripts/verify.sh scripts/go; do
  sh -n "$script"
done
sh -n scripts/install-node.sh
for script in images/*.sh scripts/acceptance/mac-vz/*.sh; do
  bash -n "$script"
done
python3 - <<'PY'
import pathlib, plistlib
for directory in ("scripts", "images", "sites"):
    for p in pathlib.Path(directory).rglob("*.py"):
        if "node_modules" not in p.parts:
            compile(p.read_text(), str(p), "exec")
for p in pathlib.Path("deploy/launchd").glob("*.plist"):
    with p.open("rb") as f:
        config = plistlib.load(f)
    assert config["ProgramArguments"][0].startswith("/"), p
    assert config["Label"] and config["ProgramArguments"], p
print("shell, Python and launchd template syntax passed")
PY
"$go_bin" mod verify
python3 scripts/check_bds_deps.py "$go_bin"
python3 scripts/check_client_deps.py "$go_bin"
python3 -m unittest discover -s scripts -p 'test_*.py'
if ! command -v node >/dev/null 2>&1; then
  echo "node is required for web console/login tests" >&2
  exit 1
fi
node --test sites/console/*.test.cjs sites/login/*.test.cjs
"$go_bin" vet -mod=readonly ./...
GOOS=windows GOARCH=amd64 "$go_bin" vet -mod=readonly ./cmd/hbx
"$go_bin" test -mod=readonly -tags hbx_client_only -count=1 ./cmd/hbx
"$go_bin" test -mod=readonly -count=1 ./...
CGO_ENABLED=1 "$go_bin" test -mod=readonly -race -count=1 ./...
CGO_ENABLED=1 "$go_bin" test -mod=readonly -race -tags integration -count=1 ./internal/guest ./internal/transport ./internal/websso
if [ -d "./cmd/hbx" ]; then
  tmp_hbx="$(mktemp -d)"
  trap 'rm -rf "$tmp_hbx"' EXIT
  echo "cross-compile windows/amd64 ./cmd/hbx"
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$go_bin" build -mod=readonly -trimpath -o "$tmp_hbx/hbx.exe" ./cmd/hbx
  rm -rf "$tmp_hbx"
  trap - EXIT
fi
if [ -x "$root/.tools/go1.27.2/go/bin/go" ]; then
  scripts/build.sh
else
  tmp_build="$(mktemp -d)"
  trap 'rm -rf "$tmp_build"' EXIT
  hbx_version=$(git describe --tags --match "v[0-9]*" --always --dirty 2>/dev/null || echo dev)
  for arch in amd64 arm64; do
    for cmd in hbx sbx-relay sbx-host-helper sbx-firecracker-helper sbx-guest-helper sbx-web; do
      if [ -d "./cmd/$cmd" ]; then
        echo "cross-compile linux/$arch ./cmd/$cmd"
        set --
        if [ "$cmd" = sbx-firecracker-helper ]; then
          set -- -ldflags "-X main.version=$hbx_version"
        fi
        GOOS=linux GOARCH="$arch" CGO_ENABLED=0 "$go_bin" build -mod=readonly -trimpath "$@" -o "$tmp_build/$cmd" "./cmd/$cmd"
        rm -f "$tmp_build/$cmd"
      fi
    done
  done
  for cmd in hbx sbx-relay sbx-runtime-smoke; do
    if [ -d "./cmd/$cmd" ]; then
      echo "cross-compile darwin/arm64 ./cmd/$cmd"
      GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 "$go_bin" build -mod=readonly -trimpath -o "$tmp_build/$cmd" "./cmd/$cmd"
      rm -f "$tmp_build/$cmd"
    fi
  done
  rm -rf "$tmp_build"
  trap - EXIT
fi
echo "verification passed: formatting, static checks, Python/Web/Go unit tests, race/integration tests and cross-builds"
echo "real Mac VM, Linux KVM, FUSE and three-node acceptance are separate evidence layers"
