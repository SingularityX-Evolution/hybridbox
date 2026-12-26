# Changelog

All notable changes to Hybridbox are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] — 2026-12-27

Released on 2026-12-27 (superseding `v0.1.0`). Adds the hosted Beta console, `hbx port-forward`, `hbx mcp`, isolated preview origins, multi-tab bilingual console, and the same-domain bilingual documentation built since `v0.1.0`.

### Added

- **Hosted Beta console** at `app.hybridbox.singularity-x.ai` with GitHub sign-in, project workspaces, invitations and multi-platform node pairing.
- **Multi-tenant Web workspaces**: workspace switching, member invitations with hashed tokens, effective quota and usage views, and per-project isolation of bridge state.
- **Platform port forwarding**: `hbx port-forward SANDBOX [LOCAL:]REMOTE [...]` on Linux, macOS and Windows, with one renewable 5-minute grant per remote port, loopback-only binding, guest port discovery, reserved-port protection and `<1s` revocation when the node event channel is connected.
- **Stdio MCP server (`hbx mcp`)**: shipped in `v0.2.0` (not in `v0.1.0`) across macOS, Linux and Windows, exposing project sandbox tools for AI coding agents over MCP stdio.
- **Isolated preview origins**: sandbox web apps open on `*.preview.hybridbox.singularity-x.ai`, separate from the console origin, with a ports discovery panel.
- **Multi-tab workbench**: the console rebuilt in black and white, in Chinese and English, with collapsible and resizable panels and several open sandboxes.
- **Node packages**: signed, pinned per-platform node downloads in one POSIX installer, with resumable verified downloads. FUSE storage is opt-in, so a default macOS node install stays minimal.
- **Same-domain bilingual documentation and GEO/AEO groundwork**: static `/en/` and `/zh/` landing pages readable without JavaScript, documentation at `/en/docs/` and `/zh/docs/` with Markdown twins, `hreflang` pairs, a real `404.html`, `robots.txt`, `sitemap.xml`, `llms.txt` and `llms-full.txt`, and five canonical English pages (what Hybridbox is, an honest E2B comparison, Mac + Linux pools, creator-side egress, threat model) with full Chinese versions.

### Changed

- The documentation site no longer uses Next.js. A zero-dependency generator (`sites/docs/scripts/build.mjs`) writes static pages, and `node sites/landing/scripts/site.mjs` merges them with the landing page into one folder for static hosting. `npm run check:content` validates sources and the published output.
- The documentation was rewritten against `main`: removed stale wording about internal storage and identity setups, added the snapshot routes (`GET /v1/snapshots` and related), tenancy, metering and egress routes, and an authoritative shipped-vs-roadmap page.
- Landing page title, description and subtitle state the product category first; creator egress documents its Mac-node requirement and destination policy rules accurately; documentation links stay on `hybridbox.singularity-x.ai`.
- New landing page. The gateway and the console bridge serve its files by exact name, with the right types for fonts and images. Tests compare both lists with `sites/landing/dist`.
- The Web console has a new layout: an icon rail, a grouped sandbox list and the opened sandbox beside it with terminal, files, storage and activity. Computers use the same pattern: a compact list and the opened computer with its capacity, sandboxes, checks and technical details. All existing functions, permissions and safety checks remain.
- The console and the sign-in page no longer use the landing page stylesheet. They share `prefs.js`, `theme.css` and `favicon.svg` from `sites/console`.

#### Web console additions
- Chinese and English for the console and the sign-in page, switched in place and remembered in the browser.
- White and black themes that follow the system until one is chosen.
- Sandboxes show the name of their owner when the workspace member list has it. Names are searchable and are cleared on sign-out and workspace switch.
- A command palette (⌘K / Ctrl+K), single-key shortcuts and a key list. The terminal keeps its keys.
- Progress steps from recorded operations, retry for definite failures, and undo for sharing and role changes.
- `sites/console/tests/browser.cjs` checks languages, themes, contrast, keyboard use and layout from 360 to 1920 px. Two tests ensure that the local bridge and the gateway serve every file that the pages link.

### Fixed

- The sandbox and workspace name patterns are valid in browsers that compile them with the `v` flag.

## [0.1.0] — 2026-12-23

First public release (superseded by `v0.2.0`, which adds `hbx port-forward`, `hbx mcp`, and release metadata fixes).

### Changed

- PostgreSQL is the only production control database. SQLite remains available for local development and tests. Removed the MySQL driver and translation layer. Unsupported database configurations fail at startup.
- CI runs schema upgrades, portable transfers and control-plane lifecycle tests on PostgreSQL 17 with the race detector.
- The unified `hbx` CLI includes node and control-plane commands on Linux and macOS. Windows and `-tags hbx_client_only` builds keep only client and creator egress commands.
- All builds accept trailing `--json` on all snapshot subcommands.

### Added

#### M2 — CoW Disks, One-Way Warm Pool, Type A Encrypted Snapshots & Open-Source Packaging
- **M2 Frozen Contracts & Schema v3**:
  - Added protocol definitions for Type A workspace snapshots (`filetree-cdc-v1`, canonical `/workspace` tree digest, short-lived presigned transfer tickets, snapshot quotas) and CoW / Warm Pool buckets (`internal/protocol/snapshot.go`, `internal/protocol/warmpool.go`, `internal/protocol/m2_runtime.go`).
  - Added lossless Schema `v2 -> v3` migration across SQLite and PostgreSQL (`snapshots`, `snapshot_chunks`, `snapshot_chunk_refs`, `snapshot_quota_limits`) with portable backup/restore support.
  - Added control-plane M2 hooks (`internal/control/m2_hooks.go`), node/agent M2 hooks (`--warm-pool-config`, `--cow-mode`), and `hbx` commands (`snapshot`, `create --from-snapshot`, `node warm-pool`).
- **Developer & AI Agent Toolchain Base Image Template**:
  - Added `images/dev-toolchain.json` and `images/build-dev-toolchain.sh` (with `--dry-run` / `--print-plan` support) on top of pinned Ubuntu 24.04 LTS with `git`, `curl`, `jq`, `ripgrep`, Python 3.12, pinned Node.js 22 and Go 1.27.2 tarballs, pre-installed verified `sbx-guest-helper`, `/run/sbx-secrets` RAM-only `tmpfs`, and an optional pluggable `images/cow/` guest hook.
- **M2 Benchmarks & Cross-Platform Acceptance Harnesses**:
  - Added `scripts/benchmarks/m2_benchmark.py` and unit tests separating `simulated` vs `hardware` evidence for Cold Full-Copy vs CoW vs Warm Pool claim latency, FastCDC 5%-mutation incremental snapshot deduplication, and cross-architecture restore integrity.
  - Added `scripts/acceptance/m2_cross_platform_snapshot.py` and unit tests validating `hbx snapshot` lifecycle, cross-platform restore, Fail-Closed tamper rejection, `/run/sbx-secrets` zero-leakage, and 4-platform `hbx` client dependency purity.
  - Added non-breaking `m2_timing_summary` phase duration reporting to `cmd/sbx-runtime-smoke`.
- **Open-Source Documentation, Governance & Release Automation**:
  - Added [docs/m1-creator-egress.md](docs/m1-creator-egress.md), [docs/m1-multi-tenant-metering.md](docs/m1-multi-tenant-metering.md), and [docs/m2-cow-warmpool-snapshots.md](docs/m2-cow-warmpool-snapshots.md).
  - Upgraded root [README.md](README.md), [docs/hybridbox-architecture.md](docs/hybridbox-architecture.md), [docs/hybridbox-verification.md](docs/hybridbox-verification.md), [images/README.md](images/README.md), and [internal/runtime/firecracker/README.md](internal/runtime/firecracker/README.md).
  - Added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, GitHub issue/PR templates, and tag-triggered `.github/workflows/release.yml` publishing all 12 release binaries, `bin/manifest.json`, and `SHA256SUMS`.

#### M1 — Creator-Side Egress, STUN P2P + DERP Metering, Multi-Tenant Orgs & Pure `int64` Ledger
- **Creator-Side Egress Separation**:
  - Added `hbx daemon` (`egress-only`, `compute_quota=0`) with private `--upstream-file` support (`direct`, `http`, `https`, `socks5`, `socks5h`) keeping credentials strictly on the creator host.
  - Enforced `<1s` Fail-Closed lease/grant revocation (`200ms` heartbeat, `650ms` timeout, monotonic lease epoch) and blocked Firecracker host NAT bypass combinations.
- **Opt-in Edge STUN Discovery & Authenticated DERP Metering**:
  - Added rate-limited, anti-amplification RFC 5389 edge STUN Binding listener (`internal/transport/edge_stun.go`) paired with grant-authorized connections and `/verify`-authenticated `PeerKey` DERP byte-accounting (`internal/transport/relay_bytes_hook.go`) with bounded shutdown drain and replay-safe relay reporting.
- **Multi-Tenant Organizations, Projects & Atomic Quotas**:
  - Added Schema v2 tables (`organizations`, `projects`, `memberships`, `quota_limits`, `quota_reservations`), `closed` / `oidc-domain` / `open` registration modes, `hbx tenant` CLI, and single-writer transaction-atomic concurrency quota enforcement.
- **Pure `int64` Authoritative Metering Ledger**:
  - Added `metering_windows`, append-only `metering_ledger`, and `metering_balances` tracking exact integer `vcpu_seconds`, `memory_mib_seconds`, `relay_bytes`, `storage_mib_seconds`, and `gpu_seconds` via `hbx metering`.

#### M0-A — Host Security Hardening, Pure Client `hbx` & Core Orchestration
- **Firecracker/KVM & Mac VZ Runtime Isolation**:
  - Enforced Firecracker v1.17.0 Jailer + seccomp mode 2 + cgroup v2 (`cpu.max`, `memory.max`, `pids.max`, `io.max`) + per-VM netns/`nftables` IPv6 drop + non-sparse disk reservation and `MinFreeDiskGiB` host protection.
  - Enforced Lima 2.2.1 / Apple VZ Seatbelt offline profiles, owner emergency controls (`hbx node drain`, `hbx node panic-stop`), and `/run/sbx-secrets` RAM-only `tmpfs`.
- **Cross-Platform Pure Client & Core Platform**:
  - Delivered 4-platform `hbx` (`darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`) with client-only dependency checks, OIDC/PKCE login, mTLS node enrollment, single-sandbox sharing, renewable interactive terminals, host-controlled egress proxy, workload SPIFFE mTLS PKI, and portable SQLite/PostgreSQL control storage.

### Security
- Documented transparent two-way host/guest physical trust boundaries (`S0` vs `S1/S2` workload classification) across `README.md`, `SECURITY.md`, and M2 snapshot documentation.
- Enforced Fail-Closed cancellation on access loss, tenant disablement, or node revocation for active snapshot and restore operations.
