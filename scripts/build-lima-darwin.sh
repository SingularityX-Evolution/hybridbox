#!/bin/bash
# Build the pinned native runtime and its matching Linux guest agent.
set -euo pipefail
[[ $(uname -sm) == 'Darwin arm64' ]] || exit 1
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:-.cache/node-downloads}"
out=$(cd "${1:-.cache/node-downloads}" && pwd)
name=lima-2.2.1-Darwin-arm64.tar.gz
src=$(mktemp -d /tmp/hbx-lima-build-XXXXXX)
trap 'python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1])" "$src"' EXIT
git clone --quiet --depth 1 --branch v2.2.1 https://github.com/lima-vm/lima.git "$src"
cd "$src"
test "$(git rev-parse HEAD)" = 27bc4c4b101e27994e01e36566a0f2091bbca507
git apply --unidiff-zero "$here/patches/lima-2.2.1-vz-nbd.patch"
mkdir -p dist/bin dist/share/lima
flags='-s -w -X github.com/lima-vm/lima/v2/pkg/version.Version=v2.2.1'
export MACOSX_DEPLOYMENT_TARGET=14.0
CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=false -ldflags "$flags" -o dist/bin/limactl ./cmd/limactl
otool -l dist/bin/limactl | awk '$1 == "minos" && $2 == "14.0" { ok = 1 } END { exit !ok }'
printf '%s\n' '<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>' > hbx.plist
codesign --force --sign - --entitlements hbx.plist dist/bin/limactl
codesign --verify --strict dist/bin/limactl
test "$(dist/bin/limactl --hbx-vz-nbd)" = hbx-vz-nbd-v1
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -buildvcs=false -ldflags "$flags" -o guest ./cmd/lima-guestagent
gzip -n -c guest > dist/share/lima/lima-guestagent.Linux-aarch64.gz
cp LICENSE dist/share/lima/
cd dist
python3 - "$out/$name" <<'PY'
import gzip, pathlib, sys, tarfile
with open(sys.argv[1], 'wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as gz, tarfile.open(fileobj=gz, mode='w|') as tar:
    for path in sorted(pathlib.Path('.').rglob('*')):
        if path.is_file():
            info = tarfile.TarInfo(path.as_posix())
            info.mode = 0o755 if path.name == 'limactl' else 0o644
            info.size = path.stat().st_size
            with path.open('rb') as source:
                tar.addfile(info, source)
PY
cd "$out"
shasum -a 256 "$name" | tee "$name.sha256"
