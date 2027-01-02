package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const topCommands = "help version completion update login logout whoami project nodes list ls catalog get operations volume lease snapshot create start stop force-stop delete rm resize members share revoke remote exec terminal connect mcp port-forward forward service link storage usage metering daemon egress"
const globalOptions = "--help --config --json --output -o --quiet -q"

var subcommands = map[string]string{
	"completion": "bash zsh fish powershell", "update": "--version --check --force",
	"login": "--url --issuer --ca --client-id --no-browser --offline-access", "logout": "--all",
	"volume":  "create list ls get delete rm recover-fence --name --size-bytes --durability --writer-epoch --yes -y",
	"project": "list ls use", "snapshot": "create list get delete rm --parent --name --sandbox --wait --yes -y",
	"share": "list set revoke --member --permission", "remote": "templates list get create start stop suspend resume delete operations exec --template --confirm-delete --wait",
	"mcp": "init --url --project --ca", "init": "claude cursor codex opencode antigravity --dry-run --path --hbx-bin --project",
	"service": "add list --port", "link": "create list revoke --port", "storage": "plugins catalog profile secret add create ls list get rm delete --driver --offline --file --from-json --secret-file --credentials-file --secret-ref",
	"metering": "summary ledger --scope --metric", "usage": "--scope --from --to",
	"egress": "nodes profile set --stdin --creator",
	"daemon": "--node --name --derp-map --upstream-file --managed --relay-endpoints --deny-hosts --clash-subscription-file --mihomo --mihomo-sha256", "operations": "--wait",
	"lease":  "get renew release --lease-id --expected-lease-epoch --ttl-seconds",
	"create": "--work-disk-policy --lease-ttl-seconds --egress --egress-node --egress-profile --clash-file --node --env-id --runtime --environment --from-snapshot --bds --durability --volume --mount --security-tier --storage --writable --cpu --memory --disk --idempotency-key --wait --no-wait --ready-timeout",
	"exec":   "--env-file --env -e --timeout --stdin --cwd --pty", "terminal": "--cols --rows",
	"connect": "--listen", "port-forward": "--bind --derp-map", "revoke": "--id --kind",
	"node":    "enrollment join connect status list doctor service warm-pool drain panic-stop",
	"control": "serve backup db-check db-export db-migrate db-verify db-backup-verify db-restore-sqlite",
	"dev-idp": "serve", "tenant": "register orgs projects members quotas list get create use set add revoke disable",
}

// All four shells use the same word generator. Only validated identifiers
// from authenticated reads may enter shell completion output.
func (a *app) complete(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return nil
	}
	kind := args[0]
	if kind == "words" {
		args = args[1:]
		command, last := "", ""
		if len(args) > 0 {
			command = args[0]
			last = args[len(args)-1]
		}
		if alias := aliases[command]; alias != "" {
			command = alias
		}
		words := globalOptions + " " + subcommands[command]
		switch command {
		case "":
			words += " " + topCommands
			if hostHelp != "" {
				words += " control dev-idp node agent doctor tenant bds"
			}
		case "start", "stop", "delete", "resize", "force-stop":
			words += " --wait --no-wait --ready-timeout --revision --idempotency-key"
			if command == "delete" {
				words += " --yes -y"
			}
			if command == "resize" {
				words += " --cpu --memory"
			}
		case "mcp":
			if last == "init" {
				words = subcommands["init"]
			}
		case "bds":
			if hostHelp != "" {
				words += " replica --listen --dir --token-file --tls-cert --tls-key --max-bytes"
			}
		case "metering":
			if hostHelp != "" {
				words += " adjust"
			}
		case "control":
			if supportsAgent {
				words += " rollback"
				if last == "rollback" {
					words = "freeze preflight verify resume"
				}
			}
		case "node":
			if supportsAgent {
				words += " rollback"
			}
			switch last {
			case "rollback":
				if supportsAgent {
					words = "preflight verify"
				}
			case "enrollment":
				words = "create"
			case "warm-pool":
				words = "status"
			case "service":
				words = "install start stop"
			}
		}
		switch last {
		case "--node":
			kind = "nodes"
			words = ""
		case "--durability":
			words = "local_wal replicated_wal"
		case "--runtime":
			words = "mac-vz linux-firecracker linux-gpu"
		case "--sandbox":
			kind = "sandboxes"
			words = ""
		default:
			switch command {
			case "get", "start", "stop", "force-stop", "delete", "resize", "exec", "connect", "port-forward", "terminal":
				kind = "sandboxes"
			}
			if command == "snapshot" && last == "create" || command == "share" && len(args) == 2 {
				kind = "sandboxes"
			}
		}
		for _, w := range strings.Fields(words) {
			fmt.Fprintln(a.out, w)
		}
	}
	if kind != "sandboxes" && kind != "nodes" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	c, _, err := a.open()
	if err != nil {
		return nil
	}
	defer c.Close()
	emit := func(s string) {
		if protocol.ValidID(s) {
			fmt.Fprintln(a.out, s)
		}
	}
	if kind == "nodes" {
		var nodes []protocol.Node
		if c.Do(ctx, "GET", "/v1/nodes", nil, &nodes, "") == nil {
			for _, n := range nodes {
				if !n.Revoked {
					emit(n.Name)
					emit(n.ID)
				}
			}
		}
	} else {
		var boxes []protocol.Sandbox
		if c.Do(ctx, "GET", "/v1/sandboxes", nil, &boxes, "") == nil {
			for _, b := range boxes {
				emit(b.Name)
				emit(b.ID)
			}
		}
	}
	return nil
}
func (a *app) completion(args []string) error {
	if len(args) != 1 {
		return usageError("completion bash|zsh|fish|powershell")
	}
	script := map[string]string{
		"bash": `_hbx_complete() {
    local words
    words=$(hbx __complete words "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null)
    COMPREPLY=( $(compgen -W "$words" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -F _hbx_complete hbx`,
		"zsh": `#compdef hbx
_hbx_complete() {
    local -a candidates
    candidates=("${(@f)$(hbx __complete words "${(@)words[2,CURRENT-1]}" 2>/dev/null)}")
    compadd -- "${candidates[@]}"
}
compdef _hbx_complete hbx`,
		"fish": `function __hbx_complete
    set -l words (commandline -opc)
    set -l current (commandline -ct)
    # Some Fish versions already omit the unfinished token from -opc.
    if test -n "$current"; and test (count $words) -ge 2; and test "$words[-1]" = "$current"
        set -e words[-1]
    end
    if test (count $words) -ge 2
        hbx __complete words $words[2..] 2>/dev/null
    else
        hbx __complete words 2>/dev/null
    end
end
complete -c hbx -f -a '(__hbx_complete)'`,
		"powershell": `Register-ArgumentCompleter -Native -CommandName hbx -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $prior = @($commandAst.CommandElements | Select-Object -Skip 1 | Where-Object { $_.Extent.EndOffset -le ($cursorPosition - $wordToComplete.Length) } | ForEach-Object { $_.Extent.Text })
    hbx __complete words @prior 2>$null | Where-Object { $_.StartsWith($wordToComplete) }
}`,
	}[args[0]]
	if script == "" {
		return usageError("completion bash|zsh|fish|powershell")
	}
	_, err := fmt.Fprintln(a.out, script)
	return err
}
