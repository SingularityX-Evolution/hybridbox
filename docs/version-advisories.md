# Version advisories

Run `hbx control serve --update-policy-file POLICY.json` with the other control flags. The file contains the public `updates` object itself. Use the same reviewed file and increment its revision on every control replica. Restart the control process to apply it. Invalid input prevents startup. Omitting the flag preserves four-field discovery and disables component reporting.

```json
{
  "schema": 1,
  "revision": 42,
  "channel": "stable",
  "component_status_v1": true,
  "min_compatible_agent_version": "v1.4.0",
  "min_compatible_daemon_version": "v1.4.2",
  "min_compatible_cli_version": "v1.3.0",
  "targets": [
    {
      "role": "agent",
      "os": "linux",
      "arch": "amd64",
      "latest_version": "v1.6.0",
      "recommended_version": "v1.5.4",
      "security_version": "v1.5.2",
      "protocol_min": 1,
      "protocol_max": 2,
      "release_seq": 106,
      "rollout_percent": 5,
      "drain_deadline": "2027-02-28T00:00:00Z"
    }
  ]
}
```

The numbers above illustrate a policy. Publish one target per role, OS and architecture. Roles are `cli`, `agent`, `daemon`, `host_helper` and `guest_helper`. Supported channels are `stable`, `beta`, `preview` and `canary`. A target can omit its security floor and UTC deadline. Keep at least N and N−1 interoperable. Announce planned changes at least 30 days in advance and cover a full release cycle. These are operator commitments. The server does not infer announcement dates from release numbers.

Only `GET /v1/discovery?updates=1` exposes this public policy. Keep private data out of it. The console shows running and recommended versions, a short SHA-256 prefix when available and an advisory deadline. `would_block` shows the effect of a compatibility floor, a disjoint protocol range or a missed security deadline. Unknown versions remain unknown. No deadline changes placement, heartbeats, grant renewals, active connections or running VMs. No software is downloaded or replaced by this feature.

## Local preferences

- Set `HBX_UPDATE_MODE` to `off`, `notify`, `security-only` or `auto-minor`. The agent also accepts `--update-mode`. Personal and community installations default to `notify`. The automatic modes only record intent during this observation phase.
- An explicitly delegated leased project agent (`--delegate-updates`) defaults to `security-only`. A managed relay can opt into that default with `HBX_DELEGATE_UPDATES=1`. Enrollment alone leaves the default unchanged. An explicit local mode takes precedence.
- The Linux privileged helper reads its independent `root_update_mode` from the fixed root-owned host helper configuration. It defaults to `off`. Neither agent flags nor discovery can grant privileged installation rights.
- `off` suppresses active checks and notices. Basic compatibility reporting can still occur through negotiated agent status. CLI notices require an interactive terminal and go to stderr. Use `hbx update --check` for a manual check.

## Mixed deployments

Upgrade the control plane first. Agents negotiate in the commands snapshot. Daemons use the `X-HBX-Egress-Epoch` response header from successful registration and confirm support through discovery. Preserve that header in a reverse proxy. Older endpoints and missing capability flags disable this background path.

Authenticated `POST /v1/component-status` requests use the existing project and identity. Project devices prove the current execution lease. A creator daemon reports its current egress epoch as `lease_epoch`. Managed relays also supply `node_lease_epoch`. Legacy agents retain device authentication. A guest measurement refers to a specific sandbox, generation and boot. Snapshots are sampled about every 45 seconds and coalesced by project, node and role. Missing measurements and release sequence zero indicate unavailable data. Reports are operational hints and cannot authorize an upgrade or establish remote attestation.
