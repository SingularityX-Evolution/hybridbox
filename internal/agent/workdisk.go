package agent

import (
	"context"
	"slices"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Invalidate cached admission immediately, including a sync that started
// before the push. Only a fresh commands snapshot can authorize reclamation.
func (a *agent) invalidateLeases(ids []string) {
	a.mu.Lock()
	a.invalidationEpoch++
	a.desired.Sandboxes = slices.Clone(a.desired.Sandboxes)
	for i, b := range a.desired.Sandboxes {
		if slices.Contains(ids, b.ID) {
			a.desired.Sandboxes[i].AccessRevoked = true
		}
	}
	a.desired.Commands = slices.DeleteFunc(slices.Clone(a.desired.Commands), func(c protocol.Command) bool {
		if !slices.Contains(ids, c.Sandbox.ID) {
			return false
		}
		if a.activeID == c.Operation.ID && a.activeCancel != nil {
			a.activeCancel()
		}
		return true
	})
	a.mu.Unlock()
	for _, id := range ids {
		if a.transport != nil {
			a.transport.CloseSandboxStreams(id)
		}
		if a.sshPool != nil {
			a.sshPool.EvictSandbox(id)
		}
	}
}

func (a *agent) reclaimLease(parent context.Context, b protocol.Sandbox) {
	rt, ok := a.runtimes[b.Runtime].(protocol.EphemeralReclaimer)
	if !ok || b.NodeID != a.cfg.Client.NodeID || b.Project != a.cfg.Client.Project || !b.HasWorkDiskLease() ||
		!b.AccessRevoked || b.Desired != "deleted" || b.LeasePhase != protocol.LeaseTearingDown {
		return
	}
	a.closeForwards(b.ID)
	if a.transport != nil {
		a.transport.CloseSandboxStreams(b.ID)
	}
	ctx, cancel := context.WithTimeout(parent, a.cfg.CommandTimeout)
	defer cancel()
	receipt, err := rt.ReclaimEphemeral(ctx, b)
	if err != nil || receipt == nil {
		// Retry on the next desired-state pass.
		return
	}
	state := protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: receipt.AlertCode}
	if receipt.ComputeAbsent {
		state.State = "deleted"
	}
	a.mu.Lock()
	a.local[b.ID] = observed{Revision: b.Revision, Generation: b.Generation, State: state}
	a.observations[b.ID] = protocol.Observation{SandboxID: b.ID, Revision: b.Revision, Generation: b.Generation, Runtime: state, TeardownReceipt: receipt}
	a.mu.Unlock()
}

func stripLeaseCapability(r *protocol.Report) bool {
	changed := false
	if r.Status != nil && (r.Status.EphemeralWorkDiskSupported || r.Status.EphemeralUsage != nil) {
		status := *r.Status
		status.EphemeralWorkDiskSupported = false
		status.EphemeralUsage = nil
		r.Status = &status
		changed = true
	}
	r.Capabilities = slices.Clone(r.Capabilities)
	for i, c := range r.Capabilities {
		if c.EphemeralWorkDiskSupported {
			r.Capabilities[i].EphemeralWorkDiskSupported = false
			changed = true
		}
	}
	return changed
}
