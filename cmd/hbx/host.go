//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"fmt"
)

const supportsAgent = true
const adjustHelp = `
hbx metering adjust --metric KIND --delta INT64 [--idempotency-key KEY] [--subject SUB] [--sandbox ID] [--node ID] [--reason TEXT]`

const nodeHelp = `  node enrollment create    Issue a single-use enrollment token
  node join                 Exchange a token from stdin for a device identity
  node connect              Pair a Mac or Linux node with --server and --token (--pair also accepted)
  node connect --upgrade   Upgrade an enrolled node in place [--state DIR] [--release-sha256 HASH]
  node status|doctor        Inspect the installed node and prerequisites
  node service install|start|stop
  node warm-pool status     Inspect warm pool capacity
  node rollback preflight|verify --runtime-state PATH [--snapshot DIGEST]
  node drain|panic-stop     Emergency host controls`

const controlHelp = `  control serve|backup      Run the TLS control plane or make an offline backup
  control rollback freeze|preflight|verify|resume --state PATH [--snapshot DIGEST]
  control db-check          Check a PostgreSQL target
  control db-export|db-migrate|db-verify
  control db-backup-verify|db-restore-sqlite`

const idpHelp = `  dev-idp serve             Run the loopback development identity provider`

const hostHelp = `

Contributor Node / Host
` + nodeHelp + `
  agent                     Run an enrolled node agent
  bds replica               Run an authenticated WAL receiver
  doctor                    Check local dependencies and configuration

Control Plane
` + controlHelp + "\n" + idpHelp + `
  tenant register|orgs|projects|members|quotas
  metering adjust           Record an administrator adjustment`

func (a *app) hostCommand(ctx context.Context, command string, args []string) error {
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		var usage string
		switch command {
		case "node":
			usage = nodeHelp
		case "control":
			usage = controlHelp
		case "dev-idp":
			usage = idpHelp
		case "tenant":
			usage = tenantUsage
		}
		if usage != "" {
			_, err := fmt.Fprintln(a.out, usage)
			return err
		}
	}
	switch command {
	case "control":
		return a.control(ctx, args)
	case "dev-idp":
		return a.idp(ctx, args)
	case "node":
		return a.node(ctx, args)
	case "agent":
		return a.agent(ctx, args)
	case "bds":
		return a.bds(ctx, args)
	case "doctor":
		return a.doctor(ctx, args)
	case "tenant":
		return runTenant(a, ctx, args)
	case "metering adjust":
		return a.meteringAdjust(ctx, args)
	default:
		return fmt.Errorf("unknown host command %q", command)
	}
}
