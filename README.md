# Hybridbox

[![License MIT](https://img.shields.io/badge/license-MIT-236653)](LICENSE)

**Hybridbox is an MIT-licensed, self-hosted microVM sandbox platform for AI coding agents and developers.** One control plane and one `hbx` CLI pool the Linux machines (Firecracker v1.17.0 on KVM, `amd64`/`arm64`) and Apple Silicon Macs (Lima 2.2.1 with Apple Virtualization) that you or your team already own. Every sandbox is an isolated Linux microVM with its own kernel and `/workspace` disk, and no direct internet access by default. Run the whole stack yourself, or start with the hosted Beta console at [app.hybridbox.singularity-x.ai](https://app.hybridbox.singularity-x.ai/console/) (GitHub sign-in).

The vision is the project's headline: *share one computer, use a whole cluster*. Today that means your own and your team's machines. An open community compute pool (milestone **M3**, limited to `S0` public or sanitized workloads) and GPU passthrough with memory snapshots (milestone **M4**) are on the roadmap and are not available yet. Hybridbox is an independent open-source project, not an internal or proprietary component.

**[v0.3.12 (2027-01-02)](CHANGELOG.md#0312---2027-01-02)** New and upgraded nodes advertise only `debian-slim-{arch}`. `hbx node connect --upgrade` keeps the node ID and removes old releases and inactive metadata after the new agent starts.

**[v0.3.11 (2027-01-01)](CHANGELOG.md#0311---2027-01-01)** Debian Slim became the default for new nodes. CI requires the compressed base OS to be under 100 MiB (rootfs and kernel combined on Linux, disk image on Mac). Node setup downloads `hbx`, `sbx-guest-helper` and any required host helper separately, plus Lima on Mac. `hbx node connect --upgrade` verifies the release signature. In the current source, setup and upgrades publish only debian-slim-{arch}. Upgrades remove old releases after the Agent starts. Use `hbx create --toolchains` for read-only development tools.

**[v0.3.10 (2027-01-01)](CHANGELOG.md#0310---2027-01-01)** Creator egress now reports offline daemons in the console and returns explicit proxy errors. Node packages support zstd images and optional read-only toolchains.

**[v0.3.9 (2027-01-01)](CHANGELOG.md#039---2027-01-01)** shows download progress, speed and estimated time remaining during installation, updates and node setup. Set `HBX_PROGRESS=0` to hide the meter.

`v0.3.8` enables Block Device Service (BDS) cloud volumes by default on Linux Firecracker and Apple Silicon Mac VZ with online `AutoSeal`, `hbx create --bds`, and Web console **Volumes (BDS)** management. `v0.3.6` added a FUSE storage plugin marketplace (`hbx storage plugins` and repeated `--mount` in `hbx create`). See the [storage guide](https://hybridbox.singularity-x.ai/en/docs/guides/storage/).

With one eligible node and environment, `hbx create dev --egress offline --wait` works without a local manifest. Use `hbx ssh` for [sandbox access](docs/ssh-access.md) and `hbx mcp init` for [agent setup](skills/hybridbox/SKILL.md) with five clients. Operators can set limits on registration and sandbox creation. See the [2026-12-27 Linux and Apple Silicon startup measurements](docs/benchmarks/v0.2-hardware/README.md) for CoW and warm-pool timings.

**Documentation:** [hybridbox.singularity-x.ai/en/docs/](https://hybridbox.singularity-x.ai/en/docs/) · [中文文档](https://hybridbox.singularity-x.ai/zh/docs/) · [llms.txt](https://hybridbox.singularity-x.ai/llms.txt)

**Start here:** [What is Hybridbox?](https://hybridbox.singularity-x.ai/en/docs/what-is-hybridbox/) · [Self-hosted E2B alternative](https://hybridbox.singularity-x.ai/en/docs/compare/e2b/) · [Mac + Linux sandbox pool](https://hybridbox.singularity-x.ai/en/docs/guides/mac-linux-sandbox-pool/) · [Creator-side egress](https://hybridbox.singularity-x.ai/en/docs/security/creator-egress/) · [Threat model](https://hybridbox.singularity-x.ai/en/docs/security/threat-model/)

Design notes in this repository: [架构总览](docs/hybridbox-architecture.md) · [创建者出口](docs/m1-creator-egress.md) · [多租户与计量](docs/m1-multi-tenant-metering.md) · [CoW / 预热池 / 快照](docs/m2-cow-warmpool-snapshots.md) · [验证指南](docs/hybridbox-verification.md) · [命令行](cmd/hbx/README.md) · [部署模板](deploy/README.md) · [控制台](docs/web-console.md) · [文档站源码](sites/docs/README.md)

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hybridbox-architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hybridbox-architecture-light.svg">
    <img alt="Hybridbox System Architecture" src="docs/assets/hybridbox-architecture-light.svg" width="100%">
  </picture>
</p>

Developers use `hbx` or the Web console to request sandboxes. The control plane (`hbx control serve`) checks permissions and quotas, then the selected node (`hbx agent`) starts the VM. A short-lived grant authorizes a direct connection or a DERP relay. For creator-side egress, run `hbx daemon` on your workstation. See the [architecture overview](docs/hybridbox-architecture.md) for the full lifecycle. The [Web SSO guide](docs/web-console.md#sso-长会话) covers bounded browser sessions, server-side OIDC refresh and encrypted restart recovery.

### Core Capabilities

| Layer | Highlights | Reference |
| --- | --- | --- |
| **Isolated Runtimes** | Firecracker v1.17.0 + Jailer + seccomp mode 2 + cgroup v2 `io.max` + per-VM netns/`nftables` on Linux; Lima 2.2.1 + Apple Virtualization + Seatbelt on macOS; non-sparse host disk protection | [Runtime images](images/README.md) · [Firecracker limits](internal/runtime/firecracker/README.md) |
| **One CLI (`hbx`)** | The Linux and macOS releases include client, node and control-plane commands. Windows runs the client, `hbx port-forward` and the creator egress daemon (`hbx daemon` runs on macOS, Linux and Windows). | [Command guide](cmd/hbx/README.md) |
| **Platform Port Forwarding (`hbx port-forward`)** | Ad-hoc loopback port forwarding (`hbx port-forward SANDBOX [LOCAL:]REMOTE [...]`) reusing one 5-minute renewable Ed25519 grant per remote port with out-of-band stream renewal, multiplexed SSH `direct-tcpip` pooling (`127.0.0.1` with `[::1]` fallback), automatic guest port discovery, `<1s` revocation push when the event channel is connected (bounded polling fallback when disconnected/legacy), and layered static + runtime internal-bridge port protection | [Command guide](cmd/hbx/README.md) · [Sandbox sharing](docs/sandbox-sharing.md) |
| **Explicit sandbox egress** | Choose your own daemon, a managed relay with a sealed proxy profile, or offline mode. Mac VZ and Linux Firecracker support public web access through the tunnel without host NAT. Both runtimes can pin a locality profile to a probe-enabled relay. Legacy instances retain their original behavior. | [Setup and acceptance](docs/egress-choice.md) |
| **Opt-in Edge STUN Discovery + Authenticated DERP Metering (M1)** | Rate-limited, anti-amplification RFC 5389 edge STUN assists P2P endpoint discovery, while grant-authorized WireGuard/tailcat sessions and `/verify`-authenticated DERP connections enforce access control and `PeerKey`-scoped relay byte accounting | [m1-multi-tenant-metering.md](docs/m1-multi-tenant-metering.md) |
| **Multi-Tenant Organizations, Projects & Atomic Quotas (M1)** | Organizations, projects, `closed`/`oidc-domain`/`open` registration modes, RBAC (`owner`/`operator`/`viewer`), and single-writer transaction-atomic quota reservations across user/project/org | [m1-multi-tenant-metering.md](docs/m1-multi-tenant-metering.md) |
| **Pure `int64` Authoritative Metering Ledger (M1)** | Append-only `metering_ledger` and `metering_balances` tracking exact integer resource units (`vcpu_seconds`, `memory_mib_seconds`, `relay_bytes`, `storage_mib_seconds`, `gpu_seconds`) with zero floating-point drift and strictly unit-only accounting | [m1-multi-tenant-metering.md](docs/m1-multi-tenant-metering.md) |
| **CoW Disk & One-Way Warm Pool (M2)** | Linux shared read-only rootfs, bounded overlay and seed drive (optional XFS reflink), macOS APFS `clonefile(2)`, and offline single-use VMs. Enable prewarming with `hbx agent --warm-pool-config FILE`. Owners and operators can inspect a node with `hbx node warm-pool status --node ID` | [m2-cow-warmpool-snapshots.md](docs/m2-cow-warmpool-snapshots.md) |
| **Block Device Service (BDS)** | Manage project volumes with `hbx volume`. Writer leases serialize publication, and sealed roots support lazy reads on a new host. | [BDS architecture](docs/bds-architecture.md) |
| **Type A Cross-Platform Encrypted Snapshots (M2)** | Schema v3, canonical file trees (`filetree-cdc-v1`), encrypted local or S3-compatible storage, and `snapshot` and `create --from-snapshot` commands in every build | [m2-cow-warmpool-snapshots.md](docs/m2-cow-warmpool-snapshots.md) |

## Control database

Use **PostgreSQL for production**. The control plane requires one writer and verifies an exclusive advisory lock at startup. Pass `--database-config FILE` with a private JSON file (mode `0600`) containing `driver` (`postgres` or `postgresql`), `host`, `port`, `database`, `user`, `password` and `sslmode` (`verify-full`). Use `sslrootcert` for a private CA. Keep credentials out of command arguments.

**SQLite** is the default for the local Quickstart and tests. Omit `--database-config` to use it. An invalid configuration stops startup. For an offline move, stop the controller, run `hbx control db-migrate` with an empty PostgreSQL target and a new backup directory, then run `hbx control db-verify` before switching. Use `hbx control db-export` and `hbx control db-restore-sqlite` to recover a portable backup into a new local state directory. Keep the snapshot object store and its encryption key separately.

The [verification guide](docs/hybridbox-verification.md) covers the PostgreSQL 17 test cluster and CI checks.

## Install (`hbx`)

On Apple silicon macOS or Linux (x86-64 or arm64), install the full CLI in `~/.local/bin` and follow the printed PATH hint if needed.

```sh
curl -fsSL https://hybridbox.singularity-x.ai/install.sh | sh
```

On Windows x64, run this in PowerShell. The default location is `%LOCALAPPDATA%\Hybridbox\bin\hbx.exe`. You can run `hbx help` in the same session. The pure-Go client includes creator egress. Node and control commands require Linux or macOS.

```powershell
irm https://hybridbox.singularity-x.ai/install.ps1 | iex
```

Both scripts resolve the latest tag from [GitHub Releases](https://github.com/SingularityX-Evolution/hybridbox/releases), check the binary against that tag’s `SHA256SUMS` before installation, then run `hbx version`. Set `HBX_VERSION` to pin a published tag or `HBX_INSTALL_DIR` to choose the installation directory. For the source examples below, replace `bin/hbx` with `hbx` if using the installed CLI.

### Homebrew and Scoop (`v0.3.12`)

Pinned `v0.3.12` manifests and SHA-256 digests from the release `SHA256SUMS` are in [`packaging/`](packaging/README.md). The packages install no background services or telemetry. Until Hybridbox is available in `homebrew-core` or Scoop `main`, use a local Homebrew tap or Scoop manifest.

```sh
# macOS (Apple Silicon) or Linux (x86-64, arm64) via a local Homebrew tap
brew tap-new <user>/hybridbox
cp packaging/homebrew/hbx.rb "$(brew --repository <user>/hybridbox)/Formula/hbx.rb"
brew install <user>/hybridbox/hbx
hbx version
```

```powershell
# Windows x64 (pure-Go client + creator egress) via local Scoop manifest
scoop install .\packaging\scoop\hbx.json
hbx version
```

## Build

Build the full CLI from the repository root on Linux or macOS with Go 1.27.2.

```sh
mkdir -p bin
CGO_ENABLED=0 go build -mod=readonly -o bin/hbx ./cmd/hbx
bin/hbx version
bin/hbx --help
```

| Build | Available commands |
| --- | --- |
| All platforms | Login, sandbox lifecycle, snapshots, sharing, remote compute, connections, usage queries and `hbx daemon` |
| Full Linux and macOS builds | All of the above plus `control`, `dev-idp`, `node`, `agent`, `doctor`, `tenant` and `metering adjust` |

Windows always builds a pure Go client. On Linux or macOS, use `CGO_ENABLED=0 go build -tags hbx_client_only -o bin/client/hbx ./cmd/hbx` for the same command set without database drivers or server, guest and runtime packages. New logins default to `~/.hbx/client.json`. Override it with `--config FILE` or `HBX_CONFIG` (the flag wins). For compatibility the CLI also checks `.hbx/client.json` and `.sbx/client.json` in the working directory, then `~/.sbx/client.json`. MCP stdio skips the working directory.

For all four release targets, run `./scripts/build.sh` in a Git checkout with Python 3.12 (defaults to requiring 20 GiB free; override via `SBX_BUILD_MIN_FREE_GB=4` in CI). The script builds 14 binaries, checks client-only dependencies on every target, and writes SHA-256 checksums to `bin/manifest.json`. Windows receives only `hbx.exe`. On Apple Silicon, `python3 scripts/bootstrap.py` optionally installs the pinned Go toolchain inside the checkout.

## Quickstart: Try the Control Plane Without a VM

Use the full build on Linux or macOS and three terminals in the same directory. Keep the development identity provider and control process on loopback. Leave the first two terminals running while you sign in.

**Terminal 1** starts a development OIDC issuer:

```sh
bin/hbx dev-idp serve --client-id hybridbox-cli --listen 127.0.0.1:9000
```

**Terminal 2** starts a SQLite control plane (Schema v3):

```sh
bin/hbx control serve --client-id hybridbox-cli --state .hbx/control --listen 127.0.0.1:8443 \
  --issuer http://127.0.0.1:9000 --project demo --members alice=owner,bob=operator
```

**Terminal 3** signs in with PKCE and inspects inventory:

```sh
bin/hbx --config .hbx/client.json login --url https://127.0.0.1:8443 \
  --issuer http://127.0.0.1:9000 --ca .hbx/control/ca.pem --dev --subject alice
bin/hbx --config .hbx/client.json --json nodes
bin/hbx --config .hbx/client.json --json list
```

An empty inventory is expected until you [enroll a node](cmd/hbx/README.md) and configure an approved image and relay. Stop the development processes with Ctrl+C and treat `.hbx` as private state.

## Practical Workflows (M1 & M2)

### 1. Creator-Side Egress (`hbx daemon`)

Store your private upstream specification (`direct`, `http://...`, `https://...`, `socks5://...`, or `socks5h://...`, such as a local Clash proxy) in a mode-`0600` file, then start the creator egress daemon on your workstation:

```sh
chmod 600 ~/.hybridbox/upstream.txt
bin/hbx --config .hbx/client.json daemon \
  --node creator-laptop \
  --derp-map https://relay.your-domain.internal/derpmap.json \
  --upstream-file ~/.hybridbox/upstream.txt
```

### 2. Organizations, projects and quotas (`hbx tenant`, full build)

`tenant orgs create` and `tenant projects create` return generated opaque `id` values; pass those returned IDs (not slugs) to subsequent commands:

```sh
ORG_ID=$(bin/hbx --config .hbx/client.json --json tenant orgs create --slug acme --name "Acme Engineering" | jq -r .id)
PROJ_ID=$(bin/hbx --config .hbx/client.json --json tenant projects create --org "$ORG_ID" --slug agents --name "Agent Pool" | jq -r .id)
bin/hbx --config .hbx/client.json tenant projects use --project "$PROJ_ID"
bin/hbx --config .hbx/client.json tenant members set --member bob --role operator
bin/hbx --config .hbx/client.json tenant quotas set --scope project \
  --max-sandboxes 8 --max-vcpu 16 --max-memory-mib 32768 --max-disk-gib 128
```

### 3. Resource Metering (`hbx metering`)

```sh
bin/hbx --config .hbx/client.json metering summary --scope project
bin/hbx --config .hbx/client.json metering ledger --metric vcpu_seconds --limit 50
```

### 4. Cross-Platform Encrypted Workspace Snapshots

Configure `hbx control serve` with a local directory (`--snapshot-store-local-dir`) or S3-compatible storage and a private `--snapshot-kek-path`. With both storage and key settings absent, authenticated snapshot routes return `501 snapshots_unavailable` and restore reservation returns `400 snapshots_unavailable`. Incomplete storage or key configuration prevents startup.

```sh
# 1. Create and inspect a snapshot. Set SNAPSHOT_ID to the returned ID.
bin/hbx --config .hbx/client.json snapshot create "$SANDBOX_ID" --name before-refactor --wait
bin/hbx --config .hbx/client.json snapshot list --json
bin/hbx --config .hbx/client.json snapshot get "$SNAPSHOT_ID"

# 2. Restore into a new sandbox.
bin/hbx --config .hbx/client.json create dev-box-clone --egress offline \
  --node "$NODE_ID" --runtime linux-firecracker \
  --environment /path/to/env.json \
  --from-snapshot "$SNAPSHOT_ID" --wait

# 3. Delete the snapshot after verifying the restored workspace.
bin/hbx --config .hbx/client.json snapshot delete "$SNAPSHOT_ID"
```

### 5. Node capacity (`hbx agent`, full build)

On an enrolled node without a managed limits file, add these options to the existing agent command to allow up to six concurrent VMs sharing a 40 GiB node disk budget:

```sh
hbx agent --config "$NODE_CONFIG" --helper "$GUEST_HELPER" --environments "$ENVIRONMENTS" \
  --max-vms 6 --max-disk-gib 40
```

- Omit either option or set it to `0` to keep that platform default. Mac VZ defaults to 2 VMs and 20 GiB. Firecracker always applies the stricter host helper policy.
- `--max-vms` accepts 0–1024. A positive value conflicts with `--unlimited-vms`, which raises the unmanaged Mac count to 1024 and leaves disk checks in place.
- `--max-disk-gib` accepts 0–1048576. A positive `--max-disk-gib-per-vm` cannot exceed an explicit positive node budget. Retained workspaces, runtime overhead, reservations, warm VMs and the host free-space reserve can limit how many VMs fit.
- With `--limits-file`, set node budgets in the file. Either positive node option causes startup to fail. Per-VM options can still tighten limits.

After the next successful agent report, inspect `status.limits.max_vms` and `status.limits.max_disk_gib` with `hbx nodes --json`.

## Security Model & Transparent Boundaries

- **Authentication & Grants**: Users authenticate with OIDC; nodes enroll with a one-time token and use mutual TLS. Short-lived grants bind access to a specific sandbox, generation, and action; revocations actively close connections. See [sharing permissions](docs/sandbox-sharing.md) and [controlled egress](docs/controlled-egress.md).
- **Two-Way Host/Guest Physical Boundary**: Standard virtualization (Firecracker/KVM and Mac VZ) strongly isolates guests from one another and from the host, and Type A snapshots encrypt `/workspace` at rest and in transit. However, **encryption at rest or in transit does not stop a malicious or compromised compute host from reading live guest memory or decrypted workspace files during execution**. Classify workloads accordingly:
  - **`S0` (public / sanitized workloads)**: Safe to run on shared or community-contributed compute nodes.
  - **`S1 / S2` (confidential source code, regulated data, or sensitive credentials)**: Must run exclusively on self-owned or organization-controlled compute node pools.
- **Secret Isolation**: Runtime workload credentials and mounts live under `/run/sbx-secrets` and `/run/sbx-mounts`, physically enforced as RAM-only `tmpfs` (`TMPFS_MAGIC`) and strictly excluded from workspace snapshots.
- **Pure `int64` Accounting**: Hybridbox records authoritative integer resource usage units (`vcpu_seconds`, `memory_mib_seconds`, `relay_bytes`, `storage_mib_seconds`, `gpu_seconds`) for capacity governance and auditability, strictly unbound from any external valuation or unit-conversion system.
- **Idempotency & Extensions**: Reuse the same idempotency key when recovering lifecycle requests; never blindly recreate on an `unknown` result. Remote compute remains disabled until a custom server registers a [remote provider](docs/architecture/core-enterprise-boundary.md).

## Verification

With Go 1.27.2, Python 3.12, Node.js 22, and a C compiler for the Go race detector, run the full local suite or individual checks:

```sh
./scripts/verify.sh
go vet ./...
go test -tags hbx_client_only ./cmd/hbx
go test -mod=readonly -race -count=1 ./...
go test -mod=readonly -tags integration -count=1 ./internal/guest ./internal/transport ./internal/websso
python3 -m unittest discover -s scripts -p 'test_*.py'
node --test sites/console/*.test.cjs sites/login/*.test.cjs
```

[CI](.github/workflows/ci.yml) runs on pull requests and pushes to `main`. [Release workflow](.github/workflows/release.yml) publishes all 14 release binaries, `manifest.json`, and `SHA256SUMS` for SHA-256 verification on semantic `v*` tags. [Hardware acceptance & M2 benchmarks](docs/hybridbox-verification.md) require dedicated KVM / Apple Silicon hosts.

## Contributing & Security

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.
- Report security vulnerabilities privately following [SECURITY.md](SECURITY.md).
- Track milestone releases in [CHANGELOG.md](CHANGELOG.md).

## License

Hybridbox is distributed under the [MIT License](LICENSE). Vendored terminal components retain their own [xterm](sites/console/vendor/xterm/LICENSE.xterm) and [addon-fit](sites/console/vendor/xterm/LICENSE.addon-fit) notices.
