# Hybridbox

[![License MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-236653)](LICENSE)

Hybridbox runs Linux sandboxes on machines you manage. A single control plane tracks identities, permissions and asynchronous operations. Node agents run VMs with Lima/VZ on Apple silicon or Firecracker/KVM on Linux. A separate work disk keeps files across stops and starts.

[架构](docs/hybridbox-architecture.md) · [命令行](cmd/sbx/README.md) · [部署模板](deploy/README.md) · [控制台](docs/web-console.md) · [中文文档站](sites/docs/README.md)

## Architecture

```mermaid
flowchart LR
    CLI["hbx / sbx"] -->|HTTPS| Control["sbx control"]
    Web["Web console"] --> Gateway["OIDC gateway"]
    Gateway --> Control
    Control --> State[("Project state")]
    Agent["sbx agent"] -->|mTLS, heartbeat and reconciliation| Control
    CLI <-->|short-lived grant| Agent
    Agent --> Runtime["Lima/VZ or Firecracker"]
    Runtime --> VM["Linux guest"]
    VM --> Disk[("Work disk")]
```

| Component | Responsibility |
| --- | --- |
| [hbx](cmd/hbx/main.go) | Lightweight client for macOS, Linux and Windows |
| [sbx](cmd/sbx/README.md) | Client commands, control plane, node enrollment and agent |
| [Control](internal/control/server.go) | Membership, operation journal, device identity and grants |
| [Agent](internal/agent) | Reconcile desired state, enforce access and manage guest connections |
| [Transport](internal/transport) | Authorized streams for terminals, exec and private services |
| [Runtime images](images/README.md) | Pinned guest inputs and host helper requirements |

## Build

Use Go 1.27.2. To build just the client and the full CLI on macOS or Linux, run these commands from the repository root.

```sh
mkdir -p bin
go build -mod=readonly -o bin/hbx ./cmd/hbx
go build -mod=readonly -o bin/sbx ./cmd/sbx
bin/hbx version
```

For the four release targets, run `./scripts/build.sh` in a Git checkout with Python 3.12 and at least 20 GiB free. The script builds 15 binaries, checks client dependencies on each platform and writes hashes to `bin/manifest.json`. Windows receives only `hbx.exe`. On Apple silicon, `python3 scripts/bootstrap.py` optionally installs the pinned Go toolchain inside the checkout.

## Try the control plane without a VM

Use a fresh checkout and three terminals in the same directory. Keep the development identity provider and control process on loopback. Leave the first two commands running while you log in.

**Terminal 1** starts a development OIDC issuer.

```sh
bin/sbx dev-idp serve --listen 127.0.0.1:9000
```

**Terminal 2** starts a single-project SQLite control plane.

```sh
bin/sbx control serve --state .sbx/control --listen 127.0.0.1:8443 \
  --issuer http://127.0.0.1:9000 --project demo --members alice=owner,bob=operator
```

**Terminal 3** signs in with PKCE and lists the project inventory.

```sh
bin/hbx --config .sbx/client.json login --url https://127.0.0.1:8443 \
  --issuer http://127.0.0.1:9000 --ca .sbx/control/ca.pem --dev --subject alice
bin/hbx --config .sbx/client.json --json nodes
bin/hbx --config .sbx/client.json --json list
```

An empty inventory is expected until you [enroll a node](cmd/sbx/README.md) and configure an approved image and relay. Stop the development processes with Ctrl+C. Treat `.sbx` as private state.

## Security model

- Users authenticate with OIDC. Nodes enroll with a one-time token and then use mutual TLS. Keep device keys, control state and storage credentials outside version control.
- A grant binds access to a sandbox and its generation. Review [sharing permissions](docs/sandbox-sharing.md) and [network policy](docs/controlled-egress.md) before granting access.
- Keep the same idempotency key when recovering a lifecycle request. Inspect the guest before deciding how to handle an unknown command result.
- Workload labels appear in certificates. Use public metadata only. Preserve the [PKI settings](deploy/README.md) when reopening an existing store.
- Remote compute is disabled until a server integration [registers a provider](docs/architecture/core-enterprise-boundary.md).

## Verification

With Go 1.27.2, Python 3.12, Node.js 22 and a C compiler for the Go race detector, run the full local suite or individual checks.

```sh
./scripts/verify.sh
go vet ./...
go test -mod=readonly -race -count=1 ./...
go test -mod=readonly -tags integration -count=1 ./internal/guest ./internal/transport ./internal/websso
python3 -m unittest discover -s scripts -p 'test_*.py'
node --test sites/console/app.test.cjs sites/login/app.test.cjs
```

[CI](.github/workflows/ci.yml) runs on pull requests and pushes to `main`. [Hardware acceptance](docs/hybridbox-verification.md) requires separate hosts, images and storage.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) includes exclusions and redistribution conditions. Read the full license before use or distribution. Vendored terminal components retain their own [xterm](sites/console/vendor/xterm/LICENSE.xterm) and [addon-fit](sites/console/vendor/xterm/LICENSE.addon-fit) notices.
