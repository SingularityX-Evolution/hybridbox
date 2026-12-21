#!/bin/bash
set -euo pipefail
repo="$(git rev-parse --show-toplevel)"
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
: "${SBX_VZ_CLIENT:?specify the active private lab client}"
: "${SBX_VZ_SANDBOX:?specify the private lab sandbox ID}"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$repo"
python3 - "$repo" "$here" "$scratch/overlay.json" <<'PY'
import json
from pathlib import Path
import sys

repo, here, output = map(Path, sys.argv[1:])
virtual = repo / "internal/transport/acceptance_real_wire_test.go"
assert not virtual.exists(), "the test overlay target must be absent"
mapping = {str(virtual): str(here / "testdata" / "real_terminal_wire_test.go")}
output.write_text(json.dumps({"Replace": mapping}))
PY
env GOMAXPROCS=4 GOFLAGS=-p=2 GOPROXY=off scripts/go test -mod=readonly -count=1 -v -timeout=7m \
  -overlay="$scratch/overlay.json" ./internal/transport -run '^TestPrivateMacVZTerminalWireExpiry$'
