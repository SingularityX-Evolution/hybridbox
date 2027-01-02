# Hybridbox Package Manifests

Pinned package manager manifests for the `hbx` CLI (`v0.3.11`), anchored to the official [GitHub Releases](https://github.com/SingularityX-Evolution/hybridbox/releases/tag/v0.3.11) binaries and `SHA256SUMS`.

- [`homebrew/hbx.rb`](homebrew/hbx.rb): macOS Apple Silicon (`darwin/arm64`) and Linux (`amd64`, `arm64`) full `hbx` binary.
- [`scoop/hbx.json`](scoop/hbx.json): Windows `amd64` pure-Go `hbx.exe` client (includes `hbx port-forward`, `hbx mcp`, and creator egress `hbx daemon`).
- [`validate.mjs`](validate.mjs) / [`validate.test.mjs`](validate.test.mjs): syntax, SHA-256 format, version alignment, and safety checks.

Hybridbox is **not** currently published in official `homebrew-core` or Scoop's `main` bucket. Use these manifests from a local checkout or your own Homebrew Tap / Scoop bucket.

## Homebrew (macOS Apple Silicon / Linux)

Modern Homebrew forbids installing directly from local file paths (`HOMEBREW_FORBID_PACKAGES_FROM_PATHS`). Create a local Tap, copy `packaging/homebrew/hbx.rb` into its `Formula/hbx.rb`, then install and verify:

```sh
brew tap-new <user>/hybridbox
cp packaging/homebrew/hbx.rb "$(brew --repository <user>/hybridbox)/Formula/hbx.rb"
brew install <user>/hybridbox/hbx
hbx version
```

To publish the formula in a shared Homebrew Tap repository, commit `packaging/homebrew/hbx.rb` as `Formula/hbx.rb` in that tap.

## Scoop (Windows x64)

Install directly from a local checkout in PowerShell:

```powershell
scoop install .\packaging\scoop\hbx.json
hbx version
```

To host in your own Scoop bucket repository, copy `packaging/scoop/hbx.json` to `bucket/hbx.json`.

## Security guarantees

- Every binary URL is pinned to `https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.11/...` with its SHA-256 digest from `SHA256SUMS`.
- No background auto-start services (`service` blocks, launchd/systemd units, or scheduled tasks), no post-install hooks, and no telemetry.

## Validation

```sh
node packaging/validate.mjs
node --test packaging/validate.test.mjs
```
