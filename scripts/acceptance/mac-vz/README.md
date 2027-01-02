# Mac VZ acceptance

Use an isolated Apple silicon machine with Lima, Python 3.12 and Go 1.27.2. Run the commands from a fresh checkout with an empty test inventory. VM scenarios allocate real resources. Keep identities, images and logs private.

## Prepare the fixture

Set `verified_base` to the raw Debian Slim ARM64 disk and `verified_manifest` to the approved `node-images-manifest.json` described in [the image guide](../../images/README.md). Populate the Go module cache before using offline mode.

~~~bash
export SBX_SOURCE="$(pwd -P)"
receipt_scripts="$SBX_SOURCE/scripts/acceptance/mac-vz"
scratch="$(TMPDIR=/private/tmp mktemp -d -t hybridbox)"
mkdir -m 700 "$scratch/input" "$scratch/results"
evidence="$scratch/results"
cp -c "$verified_base" "$scratch/input/base.img"
./scripts/build.sh
GOPROXY=off scripts/go build -mod=readonly -o "$scratch/node_fixture" "$receipt_scripts/testdata/node_fixture.go"
export SBX_NODE_FIXTURE="$scratch/node_fixture"
~~~

~~~bash
python3 -c '
import hashlib, json, pathlib, sys
scratch = pathlib.Path(sys.argv[1])
base = scratch / "input/base.img"
pin = json.loads(pathlib.Path(sys.argv[2]).read_text())["artifacts"]["debian-slim-arm64.img.zst"]["unpacked_sha256"]
with base.open("rb") as file:
    if hashlib.file_digest(file, "sha256").hexdigest() != pin:
        raise SystemExit("Debian Slim disk digest mismatch")
(scratch / "input/environment.json").write_text(json.dumps({
    "id": "debian-slim-arm64", "arch": "arm64",
    "image": str(base), "image_sha256": pin,
    "helper_path": str(pathlib.Path("bin/sbx-guest-helper-linux-arm64").resolve()),
}))
' "$scratch" "$verified_manifest"
~~~


## Run scenarios

Choose one scenario at a time within the host's resource budget. The terminal case takes over 30 minutes. Check cleanup after every run. The fleet examples request progressively more VMs.

~~~bash
python3 "$receipt_scripts/accept_vz.py" terminal "$scratch/t" \
  "$scratch/input/environment.json" "$evidence/terminal.json"
python3 "$receipt_scripts/scenarios_vz.py" shared "$scratch/s" \
  "$scratch/input/environment.json" "$evidence/shared.json"
for size in 2 4 8; do
  python3 "$receipt_scripts/scenarios_vz.py" fleet "$scratch/f$size" \
    "$scratch/input/environment.json" "$evidence/fleet-$size.json" "$size" || break
done
~~~

Inspect the control state, Lima state and guest boot IDs together. Keep state for diagnosis on failure. Use `check_release.py` only after verifying the test inventory.

## Protocol checks

`scripts/acceptance/mac-vz/verify-provider.sh` exercises loopback recovery and reordered polls without a VM. For an active test terminal, set `SBX_VZ_CLIENT` to the test client configuration and `SBX_VZ_SANDBOX` to the sandbox ID before invoking `verify-live-wire.sh`. That probe observes a second session without renewal.
