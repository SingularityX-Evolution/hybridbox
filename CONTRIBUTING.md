# Contributing to Hybridbox

Thank you for your interest in contributing to Hybridbox. Please review this guide and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## Development Environment

- **Go**: `1.27.2` (pinned in `go.mod`; on Apple Silicon macOS, `python3 scripts/bootstrap.py` can optionally install the pinned toolchain locally)
- **Python**: `3.12`
- **Node.js**: `22` (for Web console/login tests and docs content checks)
- **C compiler**: Required for `go test -race`

## Core Engineering Invariants

1. **`hbx` Four-Platform Pure-Client Boundary**: `cmd/hbx` cross-compiles cleanly for `darwin/arm64`, `linux/amd64`, `linux/arm64`, and `windows/amd64` with `CGO_ENABLED=0`. Never import server, node, runtime, guest, snapshot-engine, or warm-pool packages (`internal/control`, `internal/agent`, `internal/runtime`, `internal/onboarding`, `internal/hoststorage`, `internal/devidp`, `internal/websso`, `internal/guest`, `internal/snapshot`, `internal/warmpool`) into `cmd/hbx`.
2. **Schema Portability**: Control-plane database changes must remain compatible across SQLite, PostgreSQL, and MySQL, including deterministic portable export/import and lossless schema migration.
3. **Fail-Closed Security & Clean-Room Hygiene**: Never log credentials, upstream proxy URLs, device keys, or pre-signed URLs; never commit private hostnames, internal IPs, test credentials, or local machine paths; never fabricate hardware benchmark or KVM/VZ acceptance results.
4. **Pure `int64` Resource Accounting**: Metering code must remain strictly integer (`int64`) resource-unit accounting with overflow checks and no external valuation coupling.

## Local Verification

Run the full offline verification suite from the repository root before submitting a pull request:

```sh
./scripts/verify.sh
```

Individual suites can also be run directly:

```sh
gofmt -l cmd internal
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
go test -mod=readonly -tags integration -count=1 ./internal/guest ./internal/transport ./internal/websso
python3 -m unittest discover -s scripts -p 'test_*.py'
node --test sites/console/app.test.cjs sites/login/app.test.cjs
(cd sites/docs && npm run check:content)
```

For cross-platform release builds and `hbx` dependency purity verification:

```sh
SBX_BUILD_MIN_FREE_GB=4 ./scripts/build.sh
```

See [docs/hybridbox-verification.md](docs/hybridbox-verification.md) for M2 benchmark harnesses and hardware KVM / Apple Silicon acceptance procedures.

## Pull Request Process

- Keep pull requests focused, small, and backed by unit or integration tests.
- Update relevant documentation under `docs/` and `README.md` when changing CLI flags, API contracts, or security boundaries.
- Do not modify vendored third-party components (`sites/console/vendor/`) unless upgrading the upstream dependency intentionally with license notices intact.
- Use the provided [pull request template](.github/PULL_REQUEST_TEMPLATE.md).

## Licensing Notice

Hybridbox is distributed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). Please read [LICENSE](LICENSE) in full before contributing. By submitting a contribution, you agree that your contribution may be licensed under the same license terms.
