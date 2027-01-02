package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Implementations replace their factory in init. All writes must use the
// supplied transaction. ReserveRestore verifies the actor, ready snapshot,
// project and capacity and pins by operation ID. Transfer is called on each
// dispatch, including retries, and must recheck access before issuing URLs.
type snapshotManager interface {
	// This path runs without the API body limit, user authentication or
	// writer mutex. Verify each signed request and bound the stream here.
	ServeObjectTransfer(http.ResponseWriter, *http.Request) bool
	Close() error
	HandleSnapshotRoute(http.ResponseWriter, *http.Request, actor) error
	ReserveRestore(*storeTx, actor, protocol.Sandbox, protocol.Operation) error
	Transfer(*storeTx, actor, protocol.Sandbox, protocol.Operation) (protocol.Snapshot, protocol.SnapshotTransferTicket, error)
	OnSnapshotResult(*storeTx, protocol.Sandbox, protocol.Operation, protocol.OperationResult) error
	ReleaseRestore(*storeTx, protocol.Operation) error
	// CancelOperation drops any pending snapshot or restore for the ID.
	// Ordinary creates have no such record and must be a no-op.
	CancelOperation(*storeTx, protocol.Operation) error
	OnProjectDisabled(*storeTx, string) error
}

type warmPoolTracker interface {
	Close() error
	HandleWarmPoolRoute(http.ResponseWriter, *http.Request, actor) error
	OnNodeStatus(*storeTx, protocol.Node) error
}

var (
	newSnapshotManager = func(context.Context, *Server) (snapshotManager, error) { return unavailableSnapshots{}, nil }
	newWarmPoolTracker = func(context.Context, *Server) (warmPoolTracker, error) { return unavailableWarmPool{}, nil }
)

// Each server generation owns its workers. Close must wait for them to
// finish before the store is released, including on partial startup.
func (s *Server) startM2(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	s.cancelM2 = cancel
	var err error
	s.snapshots, err = newSnapshotManager(ctx, s)
	if err != nil {
		return err
	}
	if s.snapshots == nil {
		return errors.New("missing snapshot manager")
	}
	s.warmPool, err = newWarmPoolTracker(ctx, s)
	if err != nil {
		return err
	}
	if s.warmPool == nil {
		return errors.New("missing warm pool tracker")
	}
	if err := s.startLeaseSweep(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

const snapshotObjectPrefix = "/v1/snapshot-objects/"

type unavailableSnapshots struct{}

func (unavailableSnapshots) Close() error { return nil }
func (unavailableSnapshots) ServeObjectTransfer(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, snapshotObjectPrefix) {
		return false
	}
	writeError(w, snapshotsUnavailable())
	return true
}

func snapshotsUnavailable() error {
	return fail(http.StatusNotImplemented, "snapshots_unavailable", "workspace snapshots unavailable")
}
func (unavailableSnapshots) HandleSnapshotRoute(http.ResponseWriter, *http.Request, actor) error {
	return snapshotsUnavailable()
}
func (unavailableSnapshots) ReserveRestore(*storeTx, actor, protocol.Sandbox, protocol.Operation) error {
	return fail(http.StatusBadRequest, "snapshots_unavailable", "snapshot restore unavailable")
}
func (unavailableSnapshots) Transfer(*storeTx, actor, protocol.Sandbox, protocol.Operation) (protocol.Snapshot, protocol.SnapshotTransferTicket, error) {
	return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, snapshotsUnavailable()
}
func (unavailableSnapshots) OnSnapshotResult(*storeTx, protocol.Sandbox, protocol.Operation, protocol.OperationResult) error {
	return snapshotsUnavailable()
}
func (unavailableSnapshots) ReleaseRestore(*storeTx, protocol.Operation) error {
	return snapshotsUnavailable()
}
func (unavailableSnapshots) CancelOperation(*storeTx, protocol.Operation) error { return nil }
func (unavailableSnapshots) OnProjectDisabled(*storeTx, string) error           { return nil }

type unavailableWarmPool struct{}

func (unavailableWarmPool) Close() error { return nil }

func (unavailableWarmPool) HandleWarmPoolRoute(http.ResponseWriter, *http.Request, actor) error {
	return fail(http.StatusNotImplemented, "warm_pool_unavailable", "warm pool unavailable")
}
func (unavailableWarmPool) OnNodeStatus(*storeTx, protocol.Node) error { return nil }

// Called only after user authentication and project selection.
func (s *Server) m2Route(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	path := r.URL.Path
	parts := strings.Split(strings.TrimPrefix(path, "/v1/"), "/")
	switch {
	case path == "/v1/snapshots", strings.HasPrefix(path, "/v1/snapshots/"),
		len(parts) == 3 && parts[0] == "sandboxes" && parts[2] == "snapshots":
		return true, s.snapshots.HandleSnapshotRoute(w, r, a)
	case len(parts) == 3 && parts[0] == "nodes" && parts[2] == "warm-pool":
		if a.role != "owner" && a.role != "operator" {
			return true, fail(403, "forbidden", "operator role required")
		}
		return true, s.warmPool.HandleWarmPoolRoute(w, r, a)
	}
	return false, nil
}

func (op queuedOperation) active() bool {
	return op.State == "pending" || op.State == "running" || op.State == "unknown"
}

// Preserve dispatched lifecycle work for reconciliation. Transfers still
// hold revocable authority and pins until the terminal result arrives.
func (op queuedOperation) cancelOnAccessLoss(b protocol.Sandbox) bool {
	return op.State == "pending" || (op.active() && (op.Action == "snapshot-create" ||
		(op.Action == "create" && b.FromSnapshotID != "")))
}

// A disabled tenant or revoked node cannot finish even ordinary operations.
// The caller releases sandbox quota and credentials in this transaction.
func (s *Server) cancelActiveOperations(tx *storeTx, reason string, match func(protocol.Operation) bool) error {
	ops, err := list[queuedOperation](tx, "operation")
	if err != nil {
		return err
	}
	for _, op := range ops {
		if op.active() && match(op.Operation) {
			if err := s.cancelOperation(tx, op, reason); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) cancelOperation(tx *storeTx, op queuedOperation, reason string) error {
	if err := s.cancelTransfer(tx, op.Operation); err != nil {
		return err
	}
	if _, err := retireStartupVolume(tx, op.Operation); err != nil {
		return err
	}
	op.State, op.Error, op.UpdatedAt = "cancelled", reason, s.now()
	return put(tx, "operation", op.ID, op)
}

func (s *Server) cancelTransfer(tx *storeTx, op protocol.Operation) error {
	if op.Action == "snapshot-create" || op.Action == "create" {
		return s.snapshots.CancelOperation(tx, op)
	}
	return nil
}

// A denied refresh cancels only this operation. Roll back any partial
// issuance before cancellation so unrelated node commands still dispatch.
func (s *Server) attachTransfer(tx *storeTx, a actor, c *protocol.Command) (bool, error) {
	b, op := c.Sandbox, c.Operation
	if op.Action != "snapshot-create" && !(op.Action == "create" && b.FromSnapshotID != "") {
		return true, nil
	}
	if _, err := tx.Exec("SAVEPOINT snapshot_transfer"); err != nil {
		return false, err
	}
	snap, ticket, err := s.snapshots.Transfer(tx, a, b, op)
	if err == nil {
		c.Snapshot, c.SnapshotTicket = &snap, &ticket
		if snap.Project != a.project || c.ValidateSnapshotTransfer(s.now()) != nil {
			err = fail(409, "snapshot_conflict", "invalid snapshot transfer")
		}
	}
	if err != nil {
		var denied *apiError
		if !errors.As(err, &denied) || denied.status < 400 || denied.status >= 500 {
			return false, err
		}
		if _, e := tx.Exec("ROLLBACK TO SAVEPOINT snapshot_transfer"); e != nil {
			return false, e
		}
		// P1-1: Timeout expiry routes through the single unified timeout settlement
		// handler shared with GC so pending-quota release and provisioning-sandbox
		// cleanup obey the exact same DispatchedAtMS rules.
		if denied.code == "snapshot_operation_timed_out" {
			if exp, ok := s.snapshots.(snapshotExpirationHandler); ok {
				if e := exp.ExpireOperation(tx, op.ID); e != nil {
					return false, e
				}
				_, releaseErr := tx.Exec("RELEASE SAVEPOINT snapshot_transfer")
				return false, releaseErr
			}
		}
		if e := s.cancelTransfer(tx, op); e != nil {
			return false, e
		}
		if op.Action == "create" && op.State == "pending" {
			if e := s.tenant.ReleaseQuota(tx, b.ID, "cancelled"); e != nil {
				return false, e
			}
		}
		op.State, op.Error, op.UpdatedAt = "cancelled", "snapshot transfer denied", s.now()
		if e := put(tx, "operation", op.ID, op); e != nil {
			return false, e
		}
	}
	_, releaseErr := tx.Exec("RELEASE SAVEPOINT snapshot_transfer")
	return err == nil, releaseErr
}

// A generic observation from a node cannot stand in for the verified
// import result. Bind readiness to the original work disk and snapshot.
func restoreConfirmed(q querier, b protocol.Sandbox) (bool, error) {
	if b.FromSnapshotID == "" {
		return true, nil
	}
	id, err := get[string](q, "restore-confirmed", b.WorkDiskID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return id == b.FromSnapshotID, err
}

// Optional extension allowing the snapshot manager to run unified timeout
// settlement from Transfer (P1-1) and late restore reports (P1-2) within the
// caller's transaction.
type snapshotExpirationHandler interface {
	ExpireOperation(*storeTx, string) error
	ExpireRestoreIfNeeded(*storeTx, protocol.Sandbox, protocol.Operation) (bool, error)
}

func (s *Server) expireRestoreOnReport(tx *storeTx, b protocol.Sandbox, op protocol.Operation) (bool, error) {
	if h, ok := s.snapshots.(snapshotExpirationHandler); ok {
		return h.ExpireRestoreIfNeeded(tx, b, op)
	}
	return false, nil
}

// Optional extension allowing the snapshot manager to determine the final
// control-plane operation outcome atomically within the same transaction.
// When ignored is true (e.g., stale result from a superseded attempt),
// recordSnapshot leaves the operation record and audit log untouched (P1-2).
type snapshotOutcomeResolver interface {
	ResolveSnapshotResult(*storeTx, protocol.Sandbox, protocol.Operation, protocol.OperationResult) (state, reason string, ignored bool, err error)
}

// Taking a snapshot never changes the source machine's lifecycle or windows.
func (s *Server) recordSnapshot(tx *storeTx, b protocol.Sandbox, op protocol.Operation, res protocol.OperationResult) error {
	if res.State == "succeeded" && res.Snapshot == nil {
		return fail(400, "invalid_request", "missing snapshot result")
	}
	if res.Snapshot != nil && res.Snapshot.Validate() != nil {
		return fail(400, "invalid_request", "invalid snapshot result")
	}
	finalState, finalError := res.State, res.Error
	if resolver, ok := s.snapshots.(snapshotOutcomeResolver); ok {
		var ignored bool
		var err error
		finalState, finalError, ignored, err = resolver.ResolveSnapshotResult(tx, b, op, res)
		if err != nil {
			return err
		}
		if ignored {
			return nil
		}
	} else if err := s.snapshots.OnSnapshotResult(tx, b, op, res); err != nil {
		return err
	}
	op.State, op.Error, op.UpdatedAt = finalState, finalError, s.now()
	if err := put(tx, "operation", op.ID, op); err != nil {
		return err
	}
	return s.audit(tx, b.NodeID, "operation."+finalState, op.ID)
}
