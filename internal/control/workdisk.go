package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

const maxLeaseTTL = 24 * time.Hour

func leaseTTL(seconds int64) time.Duration {
	return time.Duration(min(seconds, int64(maxLeaseTTL/time.Second))) * time.Second
}

func validateWorkDiskRequest(b protocol.Sandbox) error {
	if b.LeaseExpired || b.LeaseID != "" || b.LeaseEpoch != 0 || !b.LeaseExpiresAt.IsZero() || b.LeasePhase != "" ||
		b.WorkDiskState != "" || b.TeardownReceipt != nil || b.AlertCode != "" {
		return fail(400, "invalid_request", "server-managed lease fields must be omitted")
	}
	if b.WorkDiskPolicy == "" && b.LeaseTTLSeconds == 0 {
		return nil
	}
	if b.WorkDiskPolicy != protocol.Ephemeral || b.LeaseTTLSeconds <= 0 || !b.ExclusiveWorkDisk() {
		return fail(400, "invalid_work_disk_policy", "ephemeral requires a positive lease TTL and a fresh local mac-vz workspace without mounts")
	}
	return nil
}

func supportsWorkDiskLease(n protocol.Node, b protocol.Sandbox) bool {
	if n.Status != nil && !n.Status.EphemeralWorkDiskSupported {
		return false
	}
	for _, c := range n.Capabilities {
		if c.Runtime == b.Runtime && c.Arch == b.Environment.Arch && c.Available && (c.NetworkIsolation || b.TrustedLab) && c.EphemeralWorkDiskSupported {
			return true
		}
	}
	return false
}

func (s *Server) createResponse(w http.ResponseWriter, op protocol.Operation, b protocol.Sandbox) error {
	if b.WorkDiskPolicy != protocol.Ephemeral {
		operationResponse(w, op)
		return nil
	}
	// An idempotent retry reads the current lease, never its obsolete epoch.
	if b.ID == "" {
		var err error
		b, err = get[protocol.Sandbox](s.store.db, "sandbox", op.SandboxID)
		if err != nil {
			return err
		}
	}
	w.Header().Set("Location", "/v1/operations/"+op.ID)
	write(w, http.StatusAccepted, protocol.CreateSandboxResponse{Operation: op, WorkDiskID: b.WorkDiskID, WorkDiskPolicy: b.WorkDiskPolicy,
		LeaseID: b.LeaseID, LeaseEpoch: b.LeaseEpoch, LeaseExpiresAt: b.LeaseExpiresAt, LeasePhase: b.LeasePhase, WorkDiskState: b.WorkDiskState})
	return nil
}

func writeLease(w http.ResponseWriter, b protocol.Sandbox) {
	// Keep an explicit null on successful teardown, including the nested proof.
	if b.TeardownReceipt != nil && b.AlertCode == "" && b.TeardownReceipt.AlertCode == "" {
		type cleanReceipt struct {
			*protocol.TeardownReceipt
			AlertCode *string `json:"alert_code"`
		}
		write(w, 200, struct {
			protocol.Sandbox
			AlertCode *string      `json:"alert_code"`
			Receipt   cleanReceipt `json:"teardown_receipt"`
		}{Sandbox: b, Receipt: cleanReceipt{TeardownReceipt: b.TeardownReceipt}})
		return
	}
	write(w, 200, b)
}

func leaseAccess(a actor, b protocol.Sandbox) error {
	if a.subject != b.Owner || a.project != b.Project || a.orgID != b.OrgID || a.node != nil {
		return fail(403, "forbidden", "sandbox lease owner required")
	}
	if !b.HasWorkDiskLease() {
		return fail(409, "invalid_lease", "sandbox has no work disk lease")
	}
	return nil
}

func (s *Server) workDiskLease(w http.ResponseWriter, r *http.Request, a actor, parts []string) error {
	id := parts[0]
	if len(parts) == 2 && r.Method == "GET" {
		b, err := get[protocol.Sandbox](s.store.db, "sandbox", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fail(404, "not_found", "sandbox not found")
		}
		if err != nil {
			return err
		}
		if err = leaseAccess(a, b); err != nil {
			return err
		}
		writeLease(w, b)
		return nil
	}
	if len(parts) != 3 || r.Method != "POST" || (parts[2] != "release" && parts[2] != "renew") {
		return fail(405, "method", "unsupported lease action")
	}
	if a.role != "owner" && a.role != "operator" {
		return fail(403, "forbidden", "write role required")
	}
	var req protocol.LeaseRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if (parts[2] == "renew" && req.TTLSeconds <= 0) || (parts[2] == "release" && req.TTLSeconds != 0) {
		return fail(400, "invalid_request", "a positive TTL is required only for renewal")
	}
	b, err := s.transitionLease(id, a, parts[2], req, time.Time{})
	if err != nil {
		return err
	}
	writeLease(w, b)
	return nil
}

// Call with Server.mu held. Acquire the row before reading the epoch and the
// clock. The same write lock works on the SQLite and PostgreSQL stores.
func (s *Server) transitionLease(id string, a actor, action string, req protocol.LeaseRequest, deadline time.Time) (protocol.Sandbox, error) {
	var b protocol.Sandbox
	changed := false
	err := s.tx(func(tx *storeTx) error {
		if _, err := tx.Exec("UPDATE objects SET data=data WHERE kind='sandbox' AND id=$1", id); err != nil {
			return err
		}
		var err error
		b, err = get[protocol.Sandbox](tx, "sandbox", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fail(404, "not_found", "sandbox not found")
		}
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if action == "expire" {
			if !b.HasWorkDiskLease() || b.LeasePhase != protocol.LeaseActive || b.LeaseID != req.LeaseID ||
				b.LeaseEpoch != req.ExpectedLeaseEpoch || !deadline.Equal(b.LeaseExpiresAt) || now.Before(b.LeaseExpiresAt) {
				return nil
			}
		} else {
			if err := leaseAccess(a, b); err != nil {
				return err
			}
			if req.LeaseID != b.LeaseID {
				return fail(409, "lease_mismatch", "lease ID does not match")
			}
			if action == "release" && (b.LeasePhase == protocol.LeaseTearingDown || b.LeaseSettled() || b.LeasePhase == protocol.LeaseQuarantined) {
				return nil
			}
			if b.LeasePhase != protocol.LeaseActive {
				return fail(409, "lease_inactive", "lease is no longer active")
			}
			if req.ExpectedLeaseEpoch != b.LeaseEpoch {
				return fail(409, "stale_lease_epoch", "lease epoch changed")
			}
		}
		if b.LeaseEpoch == ^uint64(0) {
			return fail(409, "lease_epoch_exhausted", "lease epoch exhausted")
		}
		if action == "renew" {
			if b.AccessRevoked || b.Desired != "running" || !now.Before(b.LeaseExpiresAt) || b.LeaseEpoch == ^uint64(0)-1 {
				return fail(409, "lease_inactive", "lease expired or access revoked")
			}
			next := b.LeaseExpiresAt.Add(leaseTTL(req.TTLSeconds))
			if limit := now.Add(maxLeaseTTL); next.After(limit) {
				next = limit
			}
			if !next.After(b.LeaseExpiresAt) {
				return fail(409, "lease_limit", "lease already at maximum deadline")
			}
			b.LeaseExpiresAt = next
		} else {
			// Persist why teardown began. A delayed receipt or restart must not change the result.
			b.LeaseExpired = action == "expire"
			b.LeasePhase, b.WorkDiskState = protocol.LeaseTearingDown, protocol.DiskDeleting
			b.AccessRevoked, b.Desired, b.Readiness = true, "deleted", "notready"
			b.Revision++
			ops, err := list[protocol.Operation](tx, "operation")
			if err != nil {
				return err
			}
			for _, op := range ops {
				if op.SandboxID != b.ID || !operationOutstanding(op.State) {
					continue
				}
				if err := s.cancelTransfer(tx, op); err != nil {
					return err
				}
				op.State, op.Error, op.UpdatedAt = "cancelled", "lease teardown", now
				if err := put(tx, "operation", op.ID, op); err != nil {
					return err
				}
			}
			if err := s.lifecycleEffects(tx, b, "delete-compute"); err != nil {
				return err
			}
			// Wake the agent even if there were no outstanding grants.
			s.revocations.MarkTx(tx)
		}
		b.LeaseEpoch++
		b.UpdatedAt = now
		if err := put(tx, "sandbox", id, b); err != nil {
			return err
		}
		changed = true
		return s.audit(tx, a.subject, "lease."+action, id)
	})
	if err == nil && changed && b.AccessRevoked {
		delete(s.sshReports, id)
		delete(s.listeningPorts, id)
	}
	return b, err
}

// Use one timer per controller. Rebuild it from durable sandbox state after
// restart. Renewals can only extend deadlines, so an early wake is harmless.
func (s *Server) startLeaseSweep(ctx context.Context) error {
	if err := s.mu.LockContext(ctx); err != nil {
		return err
	}
	boxes, err := list[protocol.Sandbox](s.store.db, "sandbox")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.leaseWake = make(chan struct{}, 1)
	s.leaseDone = make(chan struct{})
	go func() {
		defer close(s.leaseDone)
		for {
			var wake <-chan time.Time
			var next time.Time
			for _, b := range boxes {
				if b.LeasePhase == protocol.LeaseActive && b.HasWorkDiskLease() && (next.IsZero() || b.LeaseExpiresAt.Before(next)) {
					next = b.LeaseExpiresAt
				}
			}
			if !next.IsZero() {
				wake = time.After(max(time.Until(next), 100*time.Millisecond))
			}
			boxes = nil
			select {
			case <-ctx.Done():
				return
			case <-s.leaseWake:
			case <-wake:
			}
			if s.mu.LockContext(ctx) != nil {
				return
			}
			boxes, err = list[protocol.Sandbox](s.store.db, "sandbox")
			if err == nil {
				for i, b := range boxes {
					if b.LeasePhase != protocol.LeaseActive || !b.HasWorkDiskLease() || s.now().Before(b.LeaseExpiresAt) {
						continue
					}
					current, e := s.transitionLease(b.ID, actor{subject: "control"}, "expire", protocol.LeaseRequest{LeaseID: b.LeaseID, ExpectedLeaseEpoch: b.LeaseEpoch}, b.LeaseExpiresAt)
					if e == nil {
						boxes[i] = current
					}
				}
			}
			s.mu.Unlock()
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
					s.wakeLeaseSweep()
				}
			}
		}
	}()
	return nil
}

func (s *Server) wakeLeaseSweep() {
	select {
	case s.leaseWake <- struct{}{}:
	default:
	}
}

// The node cannot attest to project quota. Release and read back the matching
// row in the very same transaction that accepts the receipt.
func (s *Server) recordTeardown(tx *storeTx, b protocol.Sandbox, obs protocol.Observation) error {
	r := obs.TeardownReceipt
	if b.LeasePhase != protocol.LeaseTearingDown || !b.HasWorkDiskLease() || !b.AccessRevoked || b.Desired != "deleted" ||
		r == nil || r.SandboxID != b.ID || r.SandboxGeneration != b.Generation || r.Project != b.Project || r.NodeID != b.NodeID ||
		r.WorkDiskID != b.WorkDiskID || r.LeaseID != b.LeaseID || r.LeaseEpoch != b.LeaseEpoch ||
		r.LimaInstanceName != runtimeutil.ShortID("s", b.ID) || r.LimaDiskName != runtimeutil.ShortID("w", b.WorkDiskID) ||
		r.VerifiedAt.IsZero() || r.ProjectQuotaState != "" {
		return nil
	}
	if r.AlertCode == "" && (!r.NodeReleased() || obs.Runtime.State != "deleted" || obs.Runtime.Ready) {
		return nil
	}
	now := s.now().UTC()
	if r.ComputeAbsent {
		if err := s.closeRun(tx, b, "lease teardown", now); err != nil {
			return err
		}
		b.Observed = "deleted"
	}
	err := tx.QueryRow("SELECT state FROM quota_reservations WHERE sandbox_id=$1 AND project_id=$2 AND org_id=$3 AND owner_subject=$4", b.ID, b.Project, b.OrgID, b.Owner).Scan(&r.ProjectQuotaState)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if r.AlertCode != "" {
		b.LeasePhase, b.WorkDiskState, b.AlertCode = protocol.LeaseQuarantined, protocol.DiskRetained, r.AlertCode
	} else if r.NodeReleased() && r.ProjectQuotaState == "released" {
		b.LeasePhase, b.WorkDiskState = protocol.LeaseReleased, protocol.DiskDeleted
		if b.LeaseExpired {
			b.LeasePhase = protocol.LeaseExpired
		}
	} else {
		return nil
	}
	b.TeardownReceipt, b.UpdatedAt = r, now
	if err := put(tx, "sandbox", b.ID, b); err != nil {
		return err
	}
	return s.audit(tx, b.NodeID, "lease."+b.LeasePhase, b.ID)
}
