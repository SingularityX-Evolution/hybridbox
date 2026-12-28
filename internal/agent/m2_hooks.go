package agent

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

const maxSnapshotOperationResultBytes = 4096

// Snapshot implementations register during init. Both receive the approved
// local recipe. Imports must be replayable until the journal records success.
var (
	snapshotExecute func(context.Context, *agent, protocol.Runtime, protocol.Command) (protocol.SnapshotOperationResult, error)
	snapshotRestore func(context.Context, *agent, protocol.Runtime, protocol.Command) error
	warmPoolClaim   = func(ctx context.Context, rt protocol.Runtime, b protocol.Sandbox) (protocol.RuntimeState, bool, error) {
		if pool, ok := rt.(protocol.WarmPoolRuntime); ok {
			return pool.ClaimWarmVM(ctx, b)
		}
		return protocol.RuntimeState{}, false, nil
	}
)

func nativeRuntime() string {
	if runtime.GOOS == "linux" {
		return "linux-firecracker"
	}
	return "mac-vz"
}

func (a *agent) configureM2(ctx context.Context) error {
	a.installReportBudgetTransport()
	if err := a.sanitizeAndBudgetPending(ctx); err != nil {
		return err
	}
	rt := a.runtimes[nativeRuntime()]
	if mode := a.cfg.CoWMode; mode != "" {
		cow, ok := rt.(protocol.CoWRuntime)
		if !ok || !protocol.ValidCoWMode(mode) {
			return errors.New("requested disk mode unavailable")
		}
		effective, err := cow.ConfigureCoW(ctx, mode)
		if err != nil {
			return err
		}
		if !protocol.ValidCoWMode(effective) || effective == protocol.CoWModeAuto {
			return errors.New("runtime returned unresolved disk mode")
		}
		a.cfg.CoWMode = effective
	}
	if a.cfg.WarmPoolConfig == "" {
		return nil
	}
	pool, ok := rt.(protocol.WarmPoolRuntime)
	if !ok {
		return errors.New("warm pool unavailable")
	}
	var buckets []protocol.WarmPoolBucket
	if err := runtimeutil.ReadJSON(a.cfg.WarmPoolConfig, &buckets); err != nil {
		return err
	}
	for _, bucket := range buckets {
		if err := bucket.Validate(); err != nil {
			return err
		}
		if _, ok := a.recipes[bucket.Environment]; !ok {
			return errors.New("warm pool environment is not approved")
		}
	}
	recipes := make(map[string]protocol.Environment, len(a.recipes))
	for id, recipe := range a.recipes {
		recipe.HelperPath = a.cfg.HelperPath
		recipes[id] = recipe
	}
	start := func() error { return pool.ConfigureWarmPool(ctx, buckets, recipes) }
	if a.watch.trial {
		a.watch.startPool = start
		return nil
	}
	return start()
}

func (a *agent) reportM2(ctx context.Context, status *protocol.NodeStatus) {
	a.installReportBudgetTransport()
	a.reconcilePendingSettlementsOnSync(ctx, status)
	if status == nil {
		return
	}
	status.CoWMode = string(a.cfg.CoWMode)
	if pool, ok := a.runtimes[nativeRuntime()].(protocol.WarmPoolRuntime); ok {
		view := pool.WarmPoolStatus(ctx)
		status.WarmPool = &view
	}
}

// Transfer URLs are bearer capabilities. Never include them in durable intent,
// results or diagnostic strings.
func journalCommand(c protocol.Command) protocol.Command {
	c.SnapshotTicket = nil
	return c
}

func snapshotID(c protocol.Command) string {
	if c.Snapshot == nil {
		return ""
	}
	return c.Snapshot.SnapshotID
}

func snapshotRejection(c protocol.Command) string {
	b, snap, ticket := c.Sandbox, c.Snapshot, c.SnapshotTicket
	export := c.Operation.Action == "snapshot-create"
	restore := c.Operation.Action == "create" && b.FromSnapshotID != ""
	if !export && !restore {
		if snap != nil || ticket != nil {
			return "UnexpectedSnapshotTransfer"
		}
		return ""
	}
	if export && snapshotExecute == nil {
		return "SnapshotCreateUnavailable"
	}
	if restore && snapshotRestore == nil {
		return "SnapshotRestoreUnavailable"
	}
	if c.ValidateSnapshotTransfer(time.Now()) != nil {
		return "InvalidSnapshotTransfer"
	}
	return ""
}

func (a *agent) exportSnapshot(ctx context.Context, rt protocol.Runtime, c protocol.Command, state protocol.RuntimeState) error {
	r := protocol.OperationResult{OperationID: c.Operation.ID, State: "failed", Error: "SnapshotCreateFailed", Runtime: state}
	result, err := snapshotExecute(ctx, a, rt, c)
	if errors.Is(err, errSnapshotAttemptSuperseded) || errors.Is(err, errSnapshotSettlementRetryable) {
		// Superseded by a newer attempt OR awaiting retryable attempt-attributed
		// settlement (P1-2, P2-1): remove any transient "running" entry and do NOT
		// freeze an unattributed terminal failure into the local journal.
		a.mu.Lock()
		if cur, ok := a.pending[c.Operation.ID]; ok && cur.State == "running" {
			delete(a.pending, c.Operation.ID)
		}
		a.mu.Unlock()
		return nil
	}
	var persistErr *snapshotSettlementPersistenceError
	if errors.As(err, &persistErr) {
		// Pending settlement file read/write/sync/delete failed (P2-1): clear any
		// transient "running" entry without freezing a false local terminal result
		// and propagate the storage error so callers/reconcile do not silently drop it.
		a.mu.Lock()
		if cur, ok := a.pending[c.Operation.ID]; ok && cur.State == "running" {
			delete(a.pending, c.Operation.ID)
		}
		a.mu.Unlock()
		return err
	}
	var settledFail *snapshotSettledFailureError
	if errors.As(err, &settledFail) {
		r.State = "failed"
		if settledFail.Reason != "" {
			r.Error = settledFail.Reason
		}
		return a.finish(c, r)
	}
	if err == nil && result.SnapshotID == c.Snapshot.SnapshotID && result.Validate() == nil {
		r.State, r.Error, r.Snapshot = "succeeded", "", &result
		if raw, merr := json.Marshal(r); merr != nil || len(raw) > maxSnapshotOperationResultBytes {
			r.State, r.Error, r.Snapshot = "failed", "SnapshotResultTooLarge", nil
		}
	} else if ctx.Err() != nil {
		r.State = "unknown"
	}
	return a.finish(c, r)
}

func (a *agent) restoreWorkspace(ctx context.Context, rt protocol.Runtime, c protocol.Command) error {
	b := c.Sandbox
	saved := a.journal.Sandboxes[b.ID]
	if saved.RestoredFrom == b.FromSnapshotID {
		return nil
	}
	if err := snapshotRestore(ctx, a, rt, c); err != nil {
		return err
	}
	saved.RestoredFrom = b.FromSnapshotID
	a.journal.Sandboxes[b.ID] = saved
	return a.journal.save(a.journalDir)
}
