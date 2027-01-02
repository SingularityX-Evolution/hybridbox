//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func (a *app) rollback(ctx context.Context, node bool, args []string) error {
	if len(args) < 2 {
		return usageError("rollback requires freeze, preflight, verify or resume")
	}
	action := args[1]
	fs := a.flags(args[0] + " " + action)
	snapshot := fs.String("snapshot", "", "digest returned by preflight")
	verify := action == "verify"
	if !verify && action != "preflight" && (node || action != "freeze" && action != "resume") {
		return usageError("invalid rollback action")
	}
	var out *protocol.RollbackReport
	if node {
		root := fs.String("runtime-state", "", "absolute parent of the managed mac directory")
		lima := fs.String("lima", "", "installed limactl binary")
		if err := parse(fs, args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *root == "" || verify != (*snapshot != "") {
			return usageError("require --runtime-state and, only for verify, --snapshot")
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rt := macvz.New(macvz.Config{StateDir: filepath.Join(*root, "mac"), LimaBinary: *lima})
		out, _ = rt.Rollback(ctx, *snapshot, nil, nil)
	} else {
		state := fs.String("state", "", "existing control state directory")
		config := fs.String("database-config", "", "private PostgreSQL config, omitted for SQLite")
		if err := parse(fs, args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *state == "" || verify != (*snapshot != "") {
			return usageError("require --state and, only for verify, --snapshot")
		}
		out = control.RollbackDatabase(*state, *config, action, *snapshot)
	}
	if err := out.Err(); err != nil {
		return err
	}
	return json.NewEncoder(a.out).Encode(out)
}

func (a *app) bindAgentGuard(ctx context.Context, s *upgrader.StateStore, args []string) {
	s.AgentGuard = func(move func() error) error {
		cfg, err := a.agentConfig(args)
		if err != nil {
			var blocked protocol.RollbackReport
			blocked.Block("agent", "state_unreadable")
			return blocked.Err()
		}
		return agent.GuardAgentMove(ctx, cfg, move)
	}
}
