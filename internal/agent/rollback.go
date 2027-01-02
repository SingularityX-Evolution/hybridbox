package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
)

type rollbackControl interface {
	Do(context.Context, string, string, any, any, string) error
}

// Only the scoped Mac preflight returns one node, a frozen epoch and an
// explicit zero-blocker list. A partial 2xx reply is not authorization.
func cleanDeviceReport(r protocol.RollbackReport) bool {
	_, err := hex.DecodeString(r.Snapshot)
	return err == nil && len(r.Snapshot) == 64 && r.Frozen && r.Epoch != 0 && r.Nodes == 1 && r.Leases >= 0 && r.Code == "" && r.BlockingCount == 0 && r.Blockers != nil && len(r.Blockers) == 0
}

// Require positive, matching control evidence even if the peer answers 2xx.
// A pre-lease controller, unreachable peer or wrong device fails closed.
func guardedMove(ctx context.Context, rt *macvz.Adapter, control rollbackControl, execute func() error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	local, err := rt.Rollback(ctx, "", nil, nil)
	if err != nil {
		return err
	}
	request := protocol.RollbackRequest{RuntimeSnapshot: local.Snapshot}
	const path = "/v1/nodes/self/ephemeral-rollback/"
	var epoch uint64
	check := func(action string) error {
		var reply protocol.RollbackReport
		err := control.Do(ctx, "POST", path+action, request, &reply, "")
		var report *protocol.RollbackReport
		if errors.As(err, &report) {
			return report
		}
		if err != nil || !cleanDeviceReport(reply) || reply.Verified != (action == "verify") || action == "verify" && (reply.Epoch != epoch || reply.Snapshot != request.Snapshot) {
			var blocked protocol.RollbackReport
			blocked.Block("control", "control_unverified")
			return blocked.Err()
		}
		epoch, request.Snapshot = reply.Epoch, reply.Snapshot
		return nil
	}
	if err = check("preflight"); err != nil {
		return err
	}
	_, err = rt.Rollback(ctx, local.Snapshot, func() error { return check("verify") }, execute)
	return err
}

// The supervisor reopens the enrolled device after the child exits. It must
// not depend on a candidate's private health pipe surviving a crash.
func GuardAgentMove(ctx context.Context, c Config, execute func() error) error {
	root, err := filepath.Abs(c.RuntimeStateDir)
	if err != nil || c.RuntimeStateDir == "" || c.Client.NodeID == "" || c.Client.CertFile == "" || c.Client.KeyFile == "" || c.Client.Token != "" {
		var blocked protocol.RollbackReport
		blocked.Block("agent", "state_unreadable")
		return blocked.Err()
	}
	c.RuntimeStateDir = root
	peer, err := client.New(c.Client)
	if err != nil {
		var blocked protocol.RollbackReport
		blocked.Block(c.Client.NodeID, "control_unverified")
		return blocked.Err()
	}
	defer peer.Close()
	return guardedMove(ctx, macvz.New(c.macVZConfig()), peer, execute)
}
