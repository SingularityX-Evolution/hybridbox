---
name: hybridbox
description: Use the hbx CLI or Hybridbox MCP server to create, inspect, run commands in, forward ports to, and snapshot authorized development sandboxes.
license: MIT
---

# Hybridbox

Use this workflow from Claude Code, Codex, Cursor, Antigravity or OpenCode. Check the installed build with `hbx version`. Keep the same control URL, project and sandbox ID throughout a task.

## Establish scope

1. Run `hbx whoami --json`. Verify the subject, control URL and active project. If login is missing, have the owner complete `hbx login` in a trusted terminal. For self-hosted control, use the owner's HTTPS origin and trusted `--ca` file. Use `--no-browser` to open the printed URL manually. Never copy credentials or authorization links into chat.
2. Use `hbx project list --json` to find accessible projects. Only switch with authorization. `hbx project use PROJECT_ID` persists the selection. Prefer an explicit private `--config FILE` when working across accounts.
3. Check `hbx ls --json` before creating compute. Reuse an authorized sandbox when appropriate. Inspect placement with `hbx catalog --json`. Choose an organization-controlled, isolated compute node for sensitive work.

## Work in a sandbox

```sh
hbx create dev --egress offline --bds --disk 8 --json
hbx get dev --json
hbx exec dev --cwd /workspace -- pwd
hbx exec dev --env-file ./test.env -e MODE=test -- sh -c 'printf "%s\n" "$MODE"'
hbx port-forward dev 8080:3000
```

With one eligible node and one compatible environment, `create` infers placement. Omit the name to generate one. If choices are ambiguous, use `hbx create dev --egress offline --node NODE_ID --env-id ENV_ID` and specify `--runtime` if necessary. Record the returned `sandbox_id` and use it in place of `dev`. Check observed state and readiness before executing.

BDS is enabled by default in the control plane, Linux Firecracker node packages, and macOS 14+ Lima (`mac-vz` native VZ NBD), and requires a project-managed node (`owner_kind=project`) reporting BDS capability. Both platforms mount `/dev/vdb` (`ext4`) automatically at `/workspace` (formatting empty volumes once and never reformatting existing volumes). Pass `--bds` to auto-create a BDS volume sized to `--disk` GiB, or attach an existing volume you own with `--volume VOLUME_ID` (`--bds` is mutually exclusive with `--volume` and cannot be combined with `--idempotency-key`; for stable retries, run `hbx volume create` first and pass `--volume` with `--idempotency-key`). Manage volumes with `hbx volume ls|create|get|delete|recover-fence` or in the Web console at `?view=volumes`. Before running `hbx volume recover-fence`, confirm the prior writer has stopped completely — fence recovery discards unpublished data. If `hbx create --bds` creates a volume and sandbox creation fails, read `error.volume_id` from stderr JSON: on a definite 4xx rejection you may retry with `--volume` or delete it with approval; on a timeout, 5xx, or unconfirmed wait outcome, inspect `hbx operations OP_ID --wait` and `hbx volume get VOLUME_ID` first and never immediately reuse or delete the volume.

Keep guest argv after `--`. Explicit environment entries override the file. Avoid secrets in arguments, output and logs. With `--json`, exec stdout and stderr bytes are Base64. Preserve the guest exit status. Never replay a command or terminal input after an unknown result.

Forward only to loopback. The example exposes guest port 3000 on local port 8080 until the foreground process stops. Inspect reported ports with `hbx get`. Outbound internet is closed by default. Respect network policy and reserved ports. Revocation and failed authorization renewal close access. Stop and recheck permissions if that happens.

## Attach a storage instance

```sh
hbx storage plugins --json
hbx storage plugins layerfs --json
hbx storage create --from-json - --json
hbx storage ls --driver layerfs --json
hbx create analysis --egress offline --mount my-layerfs --json
```

Read `plugins` in display order. Skip entries where `instantiable` is false. Use `--offline` for local schemas only. Check the online `managed_credentials_supported` flag before sending credentials. Use the selected driver's `spec` as a template. Set a unique name (the default ID), fill in `config`, and supply the exact `credentials` keys from a trusted source via stdin. Never put values in shell arguments, history, chat, logs or a checked-in file. The API returns metadata only.

For file inputs, use `hbx storage create --driver layerfs --name my-layerfs --config store_name=workspace --secret-file store_dsn=/private/store-dsn --json` or pass a JSON credential object with `--credentials-file -`. To rotate the same set of fields, use `hbx storage secret rotate SECRET_ID --credentials-file - --json`. Shared instances use the updated credentials at their next mount. For node-local credentials, register metadata with `hbx storage secret create --id local-dsn --name local-dsn`, provision the private VALUE document on the node, and use `--secret-ref store_dsn=local-dsn`.

Use managed storage only with an S1 or S2 sandbox on a project-controlled node. The node administrator must provision the plugin and approve any required endpoint forwarding. Repeat `--mount ID[:/data/name][:ro|:rw][:optional]` for more instances. A bare ID requests a required, writable mount at `/data/ID`. The profile can enforce read-only access. Legacy `--storage` and `--mount ID=/data/name` stay read-only unless `--writable` is set. Inspect with `hbx storage get ID --json`. After confirming deletion and removing sandbox references, use `hbx storage rm ID --yes --json`.

## Preserve and release work

```sh
hbx snapshot create dev --name before-change --wait --json
hbx snapshot list --sandbox dev --json
hbx snapshot get SNAPSHOT_ID --json
hbx create restored --egress offline --from-snapshot SNAPSHOT_ID --json
hbx stop dev
hbx start dev
```

Creation, start, stop and deletion wait by default. Use `--ready-timeout 10m` for slower starts or `--no-wait` to collect an operation ID and poll `hbx operations ID --wait --json`. For retries, keep the original idempotency key and identical request. Reconcile pending or unknown results first.

Confirm ownership and destructive intent before deletion. Only with explicit approval use `hbx delete SANDBOX_ID --yes` or `hbx snapshot delete SNAPSHOT_ID --yes`. Compute deletion retains the work disk. `hbx logout` removes the local login.

## Automate safely

Global flags work on either side of the command before `--`. Use explicit `--json` for scripts and `-o text` for human tables. Read diagnostics from stderr. CLI error objects have an `error` field containing `code`, `message`, `exit_code`, `retryable` and optional HTTP status and hint.

| Exit | Action |
| --- | --- |
| 0 | Inspect the result, including asynchronous state. |
| 1 | Investigate runtime failure or cancellation. |
| 2 | Correct arguments or obtain confirmation. |
| 3 | Verify login and authorization. |
| 4 | Check the project and resource ID. |
| 5 | Resolve conflict, quota or capacity. |
| 75 | Back off and reconcile before any retry. |

For MCP, preview `hbx mcp init codex --dry-run`. Replace `codex` with `claude`, `cursor`, `opencode` or `antigravity` as needed. Review the path and command before dropping `--dry-run`. Use `--project` where supported or `--path FILE` for a custom destination. Restart the client. The stdio server uses a home login or an explicitly selected private config. Never commit a login file.
