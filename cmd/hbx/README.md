# Hybridbox CLI

Run `hbx --help` to see the commands in your build. Every build supports sandbox operations, snapshots, sharing, remote compute, `usage`, `metering summary|ledger` and [creator egress](../../docs/m1-creator-egress.md). The full Linux and macOS builds also include `control`, `dev-idp`, `node`, `agent`, `doctor`, [`tenant` and `metering adjust`](../../docs/m1-multi-tenant-metering.md). Windows and `-tags hbx_client_only` builds omit these commands. See [build instructions](../../README.md#build).

Run `hbx login` to sign in with PKCE. Control selection follows `--url`, `HBX_URL`, the saved URL, then `https://app.hybridbox.singularity-x.ai`. Check the displayed origin. Use `--ca FILE` to pin a private CA and `--issuer URL` for servers without public discovery. Interactive login opens a browser unless given `--no-browser`.

`--config FILE` overrides `HBX_CONFIG`. Default logins write to `~/.hbx/client.json`. Reads check that file, then the working directory's `.hbx/client.json` and `.sbx/client.json`, then `~/.sbx/client.json`. MCP stdio skips both working-directory paths. Run `hbx whoami` to confirm identity and path, `hbx project list` to see projects and `hbx project use ID_OR_NAME` to change the selected project. `logout` removes the active login. `logout --all` includes fallback locations unless an explicit path is selected.

For the CLI, agent and daemon, set `HTTPS_PROXY` in the process environment to tunnel control HTTPS and DERP through an HTTP or HTTPS proxy. The proxy must allow CONNECT to both configured ports. Go uses `HTTP_PROXY` only for plain HTTP. Lowercase variables also work. Use `NO_PROXY` for direct destinations. Loopback IPs and `localhost` always connect directly. Target TLS and node mTLS checks remain in effect. These settings do not configure sandbox egress.

Global flags work before and after the command until `--`. Use `--json` or `-o json` in scripts. Piped inspection commands automatically emit JSON unless you use `-o text` or `HBX_NO_AUTO_JSON=1`. CLI errors go to stderr as an `error` object in JSON mode. Exit codes are 1 for runtime failure, 2 for usage, 3 for authentication or authorization, 4 for missing resources, 5 for conflict or quota, and 75 for transient failures. Guest exits pass through. JSON command output never includes saved login tokens or transport addresses; `node enrollment create` intentionally returns the one-use token that was requested. `hbx --json exec` returns the protocol object, whose byte fields use JSON Base64 encoding.

With one eligible node advertising a single Debian Slim environment for its architecture, run `hbx create dev --egress offline` and inspect it with `hbx get dev`. You can omit the name, select `--node ID --env-id ID` or keep using a local manifest. Create, start, stop and delete wait up to five minutes by default. Use `--ready-timeout 10m` or `--no-wait` and track the returned operation ID. Scripted sandbox and snapshot deletes require `--yes`. Aliases include `ls`, `rm` and `forward`. For guest environment variables use `hbx exec dev --env-file vars -e MODE=test -- printenv MODE`.

Run `hbx completion bash` (or zsh, fish, powershell) to generate a completion script. `hbx update --check` compares releases. `hbx update` verifies the release binary against SHA256SUMS before replacement. Use `--version TAG` for a specific release. Downgrading or replacing an untagged build requires `--force`. Tagged builds check for releases at most daily in interactive sessions. Disable the notice with `-q`, `HBX_NO_UPDATE_CHECK=1` or `HBX_UPDATE_MODE=off`. A configured control server can publish a platform-specific [version advisory](../../docs/version-advisories.md).

See the [agent skill](../../skills/hybridbox/SKILL.md) for automation and `hbx mcp init` examples.

Use the full build to run local control and the development identity provider in separate processes.

```sh
hbx dev-idp serve --client-id hybridbox-cli --listen 127.0.0.1:9000
hbx control serve --client-id hybridbox-cli --state .hbx/control --issuer http://127.0.0.1:9000 --project poc --members alice=owner,bob=operator
hbx --config .hbx/client.json login --url https://127.0.0.1:8443 --ca .hbx/control/ca.pem --issuer http://127.0.0.1:9000 --dev --subject alice
```

`--dev --subject` automates the actual authorization-code/PKCE fixture flow. It is only accepted for a loopback issuer. Ordinary login prints the authorization URL and verifies the callback state, nonce, issuer, audience and signature before saving the token in a mode-0600 configuration.

Enroll a new device using the explicitly issued token over stdin. Never put it in a shell argument. `--state` must contain no previous device key:

```sh
hbx --json node enrollment create --ttl 10m --project poc
hbx node join --name studio --state .hbx/node --token-stdin
hbx agent --config .hbx/node/node.json --helper /absolute/path/sbx-guest-helper-linux-arm64 --environments /absolute/path/environments.json --runtime-state /short/private/path --relay-json /absolute/path/relay-region.json
```

The join command writes `node.json`, `ca.pem`, `device.pem`, `device-key.pem` and `grant-public-key`. It does not copy the human login token into device state. Runtime helper binaries and environment allowlists must be supplied to the agent; an enrolled identity alone does not mean VM or transport readiness.

Create explicitly placed compute using a single `protocol.Environment` JSON file. The agent's allowlist is a separate JSON array of approved environments.

```sh
hbx nodes
hbx create research --egress offline --node studio --runtime mac-vz --environment /absolute/path/environment.json --cpu 2 --memory 2048 --disk 4 --idempotency-key research-create-001 --wait
hbx exec research -- uname -a
hbx stop research --idempotency-key research-stop-001 --wait
hbx resize research --cpu 1 --memory 1536 --idempotency-key research-size-001 --wait
hbx start research --wait
hbx operations
```

An explicit idempotency key allows recovery after a lost response. Lifecycle retries recover the original operation and revision. Unknown execution results are never automatically rerun. Delete only removes compute and retains its work disk.

`resize` is available to the sandbox owner and project owner after a confirmed stop. Supply both CPU and RAM in MiB. RAM starts at 512 MiB and uses 256 MiB increments. Firecracker accepts 1 vCPU or an even count through 32. The target node sets lower limits according to its current budget. A successful operation updates the persistent VM configuration for its next start and retains the instance identity and disks. Check the capability `resource_sizing` in `hbx --json nodes` before using custom creation or resize.

Share an enrolled-node Sandbox with active members of its project using their exact OIDC subjects:

```sh
hbx members
hbx share set research --member bob --permission use
hbx share list research
hbx share set research --member bob --permission view
hbx share revoke research --member bob
```

`view` permits instance metadata and operation status; `use` also permits terminal, exec, file browsing and registered service connections; `manage` adds start/stop/force-stop. Only the instance owner or project `owner` may share or delete compute. Project `viewer` members may receive only `view`. Sharing does not permit ownership transfer or creating durable cross-instance Links. Shared instances appear in `hbx list`; use an ID when names are ambiguous. Permission changes revoke existing recipient connection grants, and node policy propagation closes their connections. Revocation does not undo commands already executed in the guest. These commands apply to enrolled Mac/Linux instances; `hbx remote` retains its separate provider-resource permissions.

Remote compute is disabled by default. A custom server can register a factory in `control.Config.RemoteFactories`. Use `hbx remote templates` to discover templates on a configured server. Keep the original idempotency key when recovering a create request. Remote exec has a 20-second limit and never retries automatically. See [provider boundaries](../../docs/architecture/core-enterprise-boundary.md).

The Web console uses `hbx terminal SANDBOX --cols 100 --rows 30` as a structured
interactive terminal bridge. This is an NDJSON interface, not a raw local TTY:
stdin accepts `{"type":"input","data":"BASE64_BYTES"}`, `{"type":"resize","cols":100,"rows":30}`
and `{"type":"close"}`. Stdout emits `ready`, `output` (base64 bytes) and `exit`
events with `state` and `exit_code`. The node opens a real SSH PTY using its pinned
guest identity. Inputs and resize events travel over the existing authorized
tailcat connection. An active terminal renews its five-minute signed grant in
place and keeps the same guest shell. Five consecutive minutes without nonempty
input or output closes the terminal; resizing, polling and renewal do not count
as activity. Revocation, failed authorization renewal, generation changes or
disconnect close the session. Clients must not reconnect
or replay inputs automatically. A lost final result remains `unknown`.

Renewable terminals require an upgraded control service and node agent before
upgrading the CLI or Web gateway. Older nodes report unsupported renewal instead
of silently imposing the old total-duration limit. A quiet foreground program
can reach the idle timeout; closing a PTY does not undo work already performed.

Registered services and links use explicit guest ports; applications must already be running inside the target VM:

```sh
hbx service add research api --port 8000
hbx connect research api --listen 127.0.0.1:18000
hbx link create source research api --port 18000
hbx link list
hbx link revoke LINK_ID
```

### Native sandbox SSH

All client builds, including Windows, support the [isolated shell profile](../../docs/ssh-access.md). Windows requires Win32-OpenSSH 8.9 or later (including 9.x on Windows 11 or updated Windows 10) or Git-for-Windows OpenSSH. Older clients that invoke `cmd.exe /c` may strip ProxyCommand quotes. With a valid login and an Ed25519 key, run the following.

```sh
hbx ssh key add research --key ~/.ssh/id_ed25519.pub
hbx ssh research -- uname -a
hbx ssh config research --alias lab --write
ssh lab
scp ./artifact lab:/workspace/
sftp lab
rsync -av -e ssh ./src/ lab:/workspace/src/
```

The generated alias binds an immutable sandbox ID and a pinned host key. Use `hbx ssh key list research` to check the applied revision and fingerprints. Use `hbx ssh config lab --remove` for local cleanup. Only `hbx ssh key remove research --id KEY_ID` or a change in access revokes authorization. SSH forwarding and IDE tunnels are disabled.

For ad-hoc developer access without pre-registering a persistent service, use `hbx port-forward` (available on Linux, macOS and Windows client-only builds):

```sh
hbx port-forward research 3000
hbx port-forward research 8080:3000 5432
hbx --json port-forward research --bind ::1 0:5173
```

- **Authorization & grant reuse**: requires `use` permission on the target sandbox (`owner`, project `owner`, or `use`/`manage` collaborator; `view`-only members are denied). `hbx port-forward` issues one 5-minute renewable Ed25519 grant per remote port and reuses it across all concurrent local connections, renewing active streams out-of-band without injecting control frames into the TCP byte stream.
- **Loopback-only local binding**: `--bind` defaults to `127.0.0.1` and accepts only explicit loopback IP literals (never `0.0.0.0`, `::`, LAN IPs or hostnames). Single-port renewal or listener failures isolate only that port without interrupting healthy sibling forwards.
- **Reserved & internal port protection**: the control plane statically rejects guest ports `22` (`sshd`), `53` (`systemd-resolved`), `3128` (creator egress proxy) and configured `NetworkPolicy.VsockForwards` at service registration and grant issuance (`hbx port-forward`, `hbx service add`, `hbx connect`). At runtime, the node agent additionally protects dynamically allocated internal storage/egress reverse-forward ports (pausing/re-checking dials across bridge rebuild epochs) and filters them from guest port discovery. Node agents pool up to 6 SSH connections (8 channels each, 48 concurrent streams per sandbox) and fall back from `127.0.0.1` to `[::1]` on connection refused.
- **Revocation & bidirectional rolling upgrade compatibility**: when a node holds an active `/v1/nodes/self/events` channel (enabled via `Desired.supports_revocation_events`), control-plane revocations (share/member/grant revocation, stop/delete, node revocation or lease rotation) wake the node immediately so active forwarded streams close in `<1s`; when disconnected or paired with an older control plane, revocation falls back cleanly to bounded `PollInterval` / `policyTTL` (30s) enforcement. Guest listening-port reporting is negotiated via `Desired.supports_listening_ports` with a one-shot 400 fallback if a rolling rollback hits a strict older control plane, and both capabilities activate automatically in-process once an upgraded control plane is reached.

Storage profiles contain typed driver settings and secret references, never passwords. Mount declarations are required and read-only unless `create --writable` is explicit. See `docs/storage-plugins.md` for the LayerFS, JuiceFS, SSHFS and OSSFS contracts:

```sh
hbx storage create --file /absolute/path/storage-profile.json
hbx storage get sample
hbx storage list
hbx create research-data --egress offline --node studio --runtime mac-vz --environment /absolute/path/environment.json --storage sample=/data/sample --wait
hbx storage delete unused-profile
```

Initial `MountAll` and `HealthProfiles` run before the creator or clash
workload proxy starts. Configure `--storage-endpoints` on the node with exact
DNS host and port approvals, including DSN metadata and object origins.

| Workload egress | Typed storage at initial mount |
| --- | --- |
| `offline` | Local SQLite/file data or approved storage forwards only. An uncovered remote endpoint returns `storage_network_unapproved` before launch. |
| `creator` | Use approved forwards or independently permitted guest routes. The creator proxy is unavailable during mount. |
| `clash` (relay) | Use approved forwards or independently permitted guest routes. The workload relay is unavailable during mount. |
| Direct (`host` or existing routing) | Without mappings, guest network policy controls reachability. Configured mappings must cover every declared remote endpoint. |

For an offline consistent backup, stop the control process first. The command refuses an active state lock and an existing backup destination. Backups include the private CA and signing keys and must remain protected:

```sh
hbx control backup --state .hbx/control --output /absolute/private/new-backup
hbx doctor
```

A control serving remote nodes needs matching DNS/IP certificate names supplied on first creation through `--tls-names`. Existing identities are preserved; changing names does not silently rotate the server certificate. Node TLS and grant keys also survive process restarts.
