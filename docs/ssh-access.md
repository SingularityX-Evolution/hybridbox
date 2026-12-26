# Native SSH for a sandbox

A current Hybridbox login, sandbox **Use** access and an enrolled Ed25519 public key are required. The Linux guest needs an updated `sbx-guest-helper`, OpenSSH server, the `sbx` account and a pinned Ed25519 host key. Use the system OpenSSH client on macOS, Linux or Windows. Install rsync locally for rsync transfers. Windows client-only builds include every command below.

On Windows, use Win32-OpenSSH 8.9 or newer (including 9.x, on Windows 11 or updated Windows 10) or Git-for-Windows OpenSSH. Legacy Windows clients that launch the proxy through `cmd.exe /c` can strip the quotes around the executable and client configuration paths. Keep both paths quoted and upgrade the client if that happens.

## Connect

```sh
hbx ssh key add research --key ~/.ssh/id_ed25519.pub
hbx ssh research
hbx ssh research -- printf '%s\n' 'a single argument'
hbx ssh config research --alias lab --identity ~/.ssh/id_ed25519 --write
ssh lab
ssh -T lab uname -a
ssh -t lab bash
scp ./file lab:/workspace/
sftp lab
rsync -av -e ssh ./src/ lab:/workspace/src/
```

`hbx ssh` runs system ssh with an isolated `-F` file, passes remote argv through POSIX quoting, and propagates the client's exit status. It does not need an Include in your main config. Native commands through an alias work outside the project directory because the ProxyCommand uses absolute program and client config paths. Reinstall the alias if the executable or client config moves. The default identity path is `~/.ssh/id_ed25519`. Only OpenSSH opens the local private identity. The node never receives it.

Only the `shell` profile is supported. It provides shell, PTY, non-PTY commands and internal SFTP. SSH TCP, Unix socket, agent, X11 and tunnel forwarding are disabled. IDE extensions that require forwarding are unsupported. The shell still has the existing guest account's rights, including any sudo privileges granted by the image. This is access to a shared sandbox, not Unix account isolation between its collaborators.

## Manage keys

```text
hbx ssh key add NAME [--key PATH | --all | --stdin] [--wait 15s] [--yes]
hbx ssh key list NAME [--all-users]
hbx ssh key remove NAME (--id KEY_ID | --fingerprint SHA256:...) [--yes]
```

Without a selector the CLI requires one distinct usable Ed25519 key among local `~/.ssh/*.pub` files. Use `--all` to review eligible fingerprints and confirm, or `--yes` for automation. Standard input and file input accept a single line with an optional final LF or CRLF. The parser removes trailing key labels before upload. It rejects options, certificates, control characters, private keys, multiple lines and input over 8 KiB. RSA is unsupported. The node additionally refuses its management key and guest host key. Each subject can have eight keys. A sandbox has at most 128 slots (including tombstones) and 128 active keys.

Key changes persist in control first. HTTP 202 and unequal `revision` / `applied_revision` indicate a pending guest update. `--wait 0s` returns immediately. A timeout leaves the saved revision intact. Check node connectivity, guest readiness, helper version, pin and `hbx ssh key list NAME` before retrying. Re-adding the same key is idempotent. A revision conflict requires a fresh listing. Changing a keyset disconnects existing SSH sessions for that subject.

With **Use** you can enroll, inspect or remove your own keys. **Use + Manage** also allows listing all fingerprints and removing another subject's key by ID. No API adds a key for another subject. The fingerprint selector searches your own list. A lost Use permission clears the slot, advances its revision and revokes live SSH grants. A restored share must enroll again. Stop/start retains authority and host pin. Deleting the instance retires authority. A replacement with the same name gets a fresh identity and empty keys.

## Configure trust

```text
hbx ssh config [NAME] [--write] [--identity PATH] [--alias SAFE]
hbx ssh-config NAME [--write] --refresh-host-key --expect SHA256:...
hbx ssh config [ALIAS_OR_ID] --remove
hbx ssh-proxy SANDBOX [--binding ID]
```

A plain preview creates no directories or files. Omitting NAME enumerates existing local bindings and `--write` includes them. Removal works offline with the alias, sandbox ID or immutable binding ID shown after `--binding` in the preview. Prefer the binding ID when several control domains share a sandbox ID. Removing a private `-F` binding leaves the main config untouched. Omitting the selector on removal removes all hbx bindings locally. This does not revoke any server-side key. Proxy stdin and stdout carry binary data. Diagnostics go to stderr and `--json` is rejected for proxy and native ssh.

Managed data lives in `~/.ssh/hbx`. Directories are private (0700) and files are 0600 or private Windows ACL equivalents. The parent `~/.ssh` must be a plain directory. Private bindings can coexist with an inherited parent ACL or a readable main config. Updating the main config requires private file permissions and a safe parent directory. A single top-level `# >>> hbx >>>` ... `# <<< hbx <<<` Include refers to the generated file. hbx backs up the original file inside its private directory before replacement. Conflicting aliases, complex patterns, other Includes, Match blocks, symlinks and unsafe command substitutions are refused. Use `hbx ssh NAME` if automatic installation is unsuitable. Bindings contain only stable identity, trust and local paths. The generated client uses a distinct HostKeyAlias, strict checking, a dedicated `known_hosts` and `empty_global_hosts`, and no connection sharing. Login tokens, private keys and peer transport addresses are excluded.

On first enrollment the node obtains the public host key from the successfully authenticated management handshake. A mismatched report quarantines access and revokes grants. A manager must independently verify the replacement and approve it with `POST /v1/sandboxes/{id}/ssh/host-pin/rotate` using both `old_fingerprint` and `new_fingerprint`. A verified management connection must exist first. After fresh sync, use `hbx ssh config NAME --refresh-host-key --expect SHA256:...` to update an existing binding and known_hosts while retaining its alias, identity and Include status. Add `--write` when installing an alias in the main config. Do not disable strict checking to resolve a mismatch.

## Protocol and revocation

Control stores `ssh-keysets-v1`, `ssh-host-pin-v1` and single-use `ssh-use` rows in the schema 3 objects table. User endpoints under `/v1/sandboxes/{id}/ssh/` include GET `info`, GET `keys` (optional `?scope=all`), POST `keys` with `keys` and `expected_revision`, POST `keys/remove` with `key_id` and the rotation endpoint. Only the owning authenticated node can submit boot-bound `POST /v1/nodes/self/ssh-sync` and `POST /v1/nodes/self/ssh-confirm` requests.

The node projects one slot per subject under `/run/hbx-ssh/<slot>/<revision>`. This leaves port 22 and the management authorized_keys file unchanged. A root helper validates identity and the high-water mark before launching one `sshd -i` on a connected loopback socket pair. It closes the ephemeral listener before launching sshd. The proxy checks the pinned binding and resolved peer, requests a dedicated signed `ssh-tunnel` grant, and renews the same stream out of band. Direct traffic generates no relay usage records. DERP reporting uses existing edge byte counters and the original grant issuance time across renewals.

A grant admits one stream. A lost first confirmation may consume that grant, so reconnect with a new one. Active nodes confirm up to 64 streams in one batch approximately every 250 ms. No SSH bytes flow before approval. The deadline is the earliest of grant expiry, execution lease expiry where applicable and 750 ms from the affirmative request's start. Event push normally tears down revoked sessions in under a second. Lost connectivity also stops forwarding on permit expiry. This intentionally favors revocation over availability on slow networks. Guest projection cleanup is reconciled when the guest is reachable. A stopped or deleted guest loses its volatile projection. Portable database dumps retire SSH sessions and preserve keysets and pins.
