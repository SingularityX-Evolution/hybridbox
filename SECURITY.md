# Security Policy

## Supported Versions

Security fixes are maintained for the active development branch and the latest tagged release series:

| Version | Supported |
| --- | --- |
| `main` (unreleased) | Yes |
| Latest `v*` release | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting (Security Advisories)** on this repository. Include:

- Affected component (`cmd/hbx`, `cmd/sbx`, `internal/control`, `internal/agent`, `internal/egress`, `internal/transport`, `internal/runtime/firecracker`, `internal/runtime/macvz`, or image recipes)
- Reproduction steps, proof-of-concept, or affected commit/version
- Assessed impact and any known mitigations

### Response SLA

- **Acknowledgement**: Within 48 hours of receipt
- **Initial Triage & Severity Assessment**: Within 5 business days
- **Remediation & Coordinated Disclosure**: Target fix and advisory publication within 30 days for critical/high issues (adjusted in coordination with the reporter when complex runtime or protocol migrations are required)

## Security Architecture & Transparent Boundaries

Hybridbox enforces defense-in-depth isolation across control, transport, and compute layers:

- **Control & Transport**: OIDC authentication for users, mutual TLS for enrolled nodes, Ed25519-signed short-lived grants bound to sandbox ID and generation, and active connection teardown on revocation.
- **Guest & Host Isolation**: Linux compute nodes run Firecracker v1.17.0 inside Jailer with seccomp mode 2, cgroup v2 (`cpu.max`, `memory.max`, `pids.max`, `io.max`), per-VM network namespaces, and default-drop `nftables`; Apple Silicon nodes run Lima/VZ under Seatbelt offline profiles.
- **Secret Isolation**: Runtime workload secrets and mounts live in `/run/sbx-secrets` and `/run/sbx-mounts` backed by RAM-only `tmpfs` (`TMPFS_MAGIC`) and are strictly excluded from Type A workspace snapshots.
- **Creator Egress Credential Isolation**: `hbx daemon` keeps private upstream proxy URLs and credentials strictly on the creator workstation and enforces `<1s` Fail-Closed session termination.
- **One-Way Warm Pool**: Idle pooled VMs hold zero tenant identity and no network egress; claimed, failed, or stopped VMs are always destroyed and never recycled.

### Two-Way Physical Trust Boundary

Standard virtualization isolates guests from one another and from the host, and Type A snapshots protect `/workspace` at rest and in transit with AEAD envelope encryption. However, **disk and transport encryption do not prevent a malicious or compromised compute host from inspecting live guest memory or decrypted workspace files during execution**.

Operators and users should classify workloads accordingly:

- **`S0` (public or sanitized workloads)**: Suitable for shared or third-party compute nodes.
- **`S1 / S2` (confidential source code, regulated datasets, or sensitive runtime secrets)**: Must run strictly on self-owned or organization-controlled compute node pools.
