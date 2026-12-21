#!/bin/bash
set -euo pipefail
repo="$(git rev-parse --show-toplevel)"
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$repo"
python3 - "$repo" "$here" "$scratch/overlay.json" <<'PY'
import json
from pathlib import Path
import sys

repo, here, output = map(Path, sys.argv[1:])
virtual = repo / "internal/control/acceptance_provider_order_test.go"
assert not virtual.exists(), "the test overlay target must be absent"
mapping = {str(virtual): str(here / "testdata" / "remote_order_test.go")}
output.write_text(json.dumps({"Replace": mapping}))
PY
export GOPROXY=off GOMAXPROCS=4 GOFLAGS=-p=2
scripts/go test -mod=readonly -count=1 -v ./internal/control -run '^(TestRemoteUnknownCreateRecoversSameKeyAfterRestart|TestRemoteRejectedReplayPreservesUnknownCreate|TestRemoteRejectedReplayPreservesPendingCreateAfterRestart|TestRemoteOlderPollCannotReplaceRunningMachine|TestRemoteCleanupConcurrentRequests|TestRemoteCleanupGuardsAndReplay|TestReviewRemoteCleanupAfterRevocation)$'
scripts/go test -mod=readonly -race -count=5 -v -overlay="$scratch/overlay.json" ./internal/control -run '^TestLocalProviderReorderedHTTPPolls$'
scripts/go test -mod=readonly -count=5 -v ./internal/transport -run '^TestTerminalReadTimeoutCannotEmitLateExit$'
