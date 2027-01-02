package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func (s *Server) commands(w http.ResponseWriter, r *http.Request, a actor) error {
	a.project = s.projectOf(a.node.Project)
	instance, epoch := leaseRequestProof(r)
	lease, err := s.checkNodeLease(*a.node, instance, epoch)
	if err != nil {
		return err
	}
	objects, e := listKinds(s.store.db, "sandbox", "operation", "service", "link", "revoked-grant", "managed-process", "workload-credential", sshKeysKind)
	if e != nil {
		return e
	}
	sandboxes, e := decodeKind[protocol.Sandbox](objects, "sandbox")
	if e != nil {
		return e
	}
	ops, e := decodeKind[queuedOperation](objects, "operation")
	if e != nil {
		return e
	}
	services, e := decodeKind[protocol.Service](objects, "service")
	if e != nil {
		return e
	}
	links, e := decodeKind[protocol.Link](objects, "link")
	if e != nil {
		return e
	}
	revision, e := policyRevision(s.store.db)
	if e != nil {
		return e
	}
	out := protocol.Desired{Commands: []protocol.Command{}, Sandboxes: []protocol.Sandbox{}, Services: []protocol.Service{}, Links: []protocol.Link{}, RevokedGrants: []string{}, PolicyRevision: revision, GrantPublicKey: s.publicKey(), SupportsListeningPorts: true, SupportsRevocationEvents: true}
	if s.updates != nil {
		out.SupportsComponentStatusV1 = s.componentEnabled()
		out.UpdatePolicyRevision = s.updates.Revision
	}
	out.LeaseEpoch = lease.Epoch
	out.SupportsSSHAccessV1 = true
	byID := map[string]protocol.Sandbox{}
	for _, b := range sandboxes {
		if s.inProject(a, b.Project) && b.NodeID == a.node.ID {
			out.Sandboxes = append(out.Sandboxes, b)
			byID[b.ID] = b
		}
	}
	for _, o := range objects {
		if o.kind == sshKeysKind && byID[o.id].ID != "" {
			out.SSHTargets = append(out.SSHTargets, o.id)
		}
	}
	out.RevokedGrants, e = s.nodeRevokedGrants(s.store.db, a, objects, byID)
	if e != nil {
		return e
	}
	for _, v := range services {
		if !s.inProject(a, v.Project) {
			continue
		}
		if _, ok := byID[v.SandboxID]; ok {
			out.Services = append(out.Services, v)
		}
	}
	for _, v := range links {
		if !s.inProject(a, v.Project) {
			continue
		}
		if _, ok := byID[v.SourceSandboxID]; ok {
			out.Links = append(out.Links, v)
		} else if _, ok := byID[v.TargetSandboxID]; ok {
			out.Links = append(out.Links, v)
		}
	}
	if lease.Epoch > 0 {
		if held, err := s.handoverActive(*a.node); err != nil {
			return err
		} else if held {
			// Maintenance (including revocations) continues, with no work dispatched.
			write(w, 200, out)
			return nil
		}
	}
	pending := []queuedOperation{}
	for _, op := range ops {
		b, ok := byID[op.SandboxID]
		revision := b.Revision
		if op.Deferred {
			revision++
		}
		if s.inProject(a, op.Project) && op.NodeID == a.node.ID && operationOutstanding(op.State) && ok && op.ExpectedRevision == revision {
			pending = append(pending, op)
		}
	}
	if len(pending) == 0 {
		if err := s.addWorkloadCommands(&out, byID, objects); err != nil {
			return err
		}
		bindAgentKernels(*a.node, &out)
		write(w, 200, out)
		return nil
	}
	var clearPorts []string
	e = s.tx(func(tx *storeTx) error {
		changed := false
		cancelReservation := func(op protocol.Operation) error {
			if byID[op.SandboxID].VolumeWriterEpoch == 0 {
				return nil
			}
			b, err := retireStartupVolume(tx, op)
			if err != nil {
				return err
			}
			if b != nil {
				byID[b.ID] = *b
				changed = true
			}
			return nil
		}
		clearPorts = nil
		for _, queued := range pending {
			op := queued.Operation
			b := byID[op.SandboxID]
			if b.WorkDiskPolicy == protocol.Ephemeral && (b.LeasePhase != protocol.LeaseActive || !supportsWorkDiskLease(*a.node, b) || !s.now().Before(b.LeaseExpiresAt)) {
				continue
			}
			role, err := s.tenant.MemberRole(tx, a.project, op.Actor)
			if err != nil {
				return err
			}
			requester := actor{subject: op.Actor, project: a.project, orgID: b.OrgID, role: role}
			access, err := s.sandboxAccess(tx, requester, b)
			if err != nil {
				return err
			}
			allowed := access.Manage
			if op.Action == "delete-compute" {
				allowed = access.Delete
			}
			if op.Action == "resize" {
				allowed = access.Delete && !b.AccessRevoked && s.projectOf(b.Project) == s.projectOf(a.node.Project) && b.Desired == "stopped"
				if op.State == "pending" {
					if !allowed || b.Observed != "stopped" || sizingCapability(*a.node, b) == nil {
						op.State, op.Error, op.UpdatedAt = "cancelled", "resize authorization, stopped state or node support changed", s.now()
						if err := put(tx, "operation", op.ID, op); err != nil {
							return err
						}
						continue
					}
					op.State, op.UpdatedAt = "running", s.now()
					if err := put(tx, "operation", op.ID, op); err != nil {
						return err
					}
				}
				// A dispatched operation may already have committed locally.
				// Recover its result without granting a new mutation after revocation.
				if sizingCapability(*a.node, b) != nil {
					out.Commands = append(out.Commands, protocol.Command{
						Operation: op, Sandbox: b, ResizeRecoveryOnly: !allowed,
					})
				}
				continue
			}
			customCreate := op.Action == "create" && (b.Runtime == "mac-vz" || b.Runtime == "linux-firecracker") && !b.Resources.Sizing().IsDefault()
			if customCreate && sizingCapability(*a.node, b) == nil {
				if op.State == "pending" {
					if err := s.cancelTransfer(tx, op); err != nil {
						return err
					}
					if err := cancelReservation(op); err != nil {
						return err
					}
					op.State, op.Error, op.UpdatedAt = "cancelled", "target node no longer reports resource sizing support", s.now()
					if err := s.tenant.ReleaseQuota(tx, b.ID, "cancelled"); err != nil {
						return err
					}
					if err := put(tx, "operation", op.ID, op); err != nil {
						return err
					}
				}
				continue
			}
			if queued.Deferred {
				// Only delegated start/stop may use a reserved next revision.
				switch op.Action {
				case "start":
					allowed = allowed && b.Observed == "stopped"
				case "stop", "force-stop":
				default:
					allowed = false
				}
			}
			if !allowed || (b.AccessRevoked && (op.Action == "create" || op.Action == "start" || op.Action == "snapshot-create")) {
				if err := s.cancelTransfer(tx, op); err != nil {
					return err
				}
				if err := cancelReservation(op); err != nil {
					return err
				}
				op.State = "cancelled"
				op.Error = "operation actor is no longer authorized"
				if queued.hasPendingQuota() {
					if err := s.tenant.ReleaseQuota(tx, b.ID, "cancelled"); err != nil {
						return err
					}
				}
				op.UpdatedAt = s.now()
				if e := put(tx, "operation", op.ID, op); e != nil {
					return e
				}
				continue
			}
			if queued.Deferred {
				s.applyLifecycleAction(&b, op.Action)
				if op.Action == "start" {
					// A denied reservation must not commit partial hook writes.
					if _, err := tx.Exec("SAVEPOINT deferred_run"); err != nil {
						return err
					}
					err := s.reserveRun(tx, requester, &b)
					var denied *apiError
					if err != nil {
						if !errors.As(err, &denied) || denied.status < 400 || denied.status >= 500 {
							return err
						}
						if _, err := tx.Exec("ROLLBACK TO SAVEPOINT deferred_run"); err != nil {
							return err
						}
					}
					if _, releaseErr := tx.Exec("RELEASE SAVEPOINT deferred_run"); releaseErr != nil {
						return releaseErr
					}
					if err != nil {
						op.State, op.Error, op.UpdatedAt = "cancelled", denied.msg, s.now()
						if err := put(tx, "operation", op.ID, op); err != nil {
							return err
						}
						continue
					}
				}
				if e := put(tx, "sandbox", b.ID, b); e != nil {
					return e
				}
				if e := s.lifecycleEffects(tx, b, op.Action); e != nil {
					return e
				}
				// Clear the marker in the same commit as the state change. A
				// retry sends the same revision and never reissues credentials.
				op.State, op.UpdatedAt = "running", s.now()
				if e := put(tx, "operation", op.ID, op); e != nil {
					return e
				}
				byID[b.ID] = b
				clearPorts = append(clearPorts, b.ID)
				changed = true
			}
			c := protocol.Command{Operation: op, Sandbox: b, BypassWarmPool: b.WorkDiskPolicy == protocol.Ephemeral}
			if dispatch, err := s.attachTransfer(tx, requester, &c); err != nil {
				return err
			} else if !dispatch {
				if err := cancelReservation(op); err != nil {
					return err
				}
				continue
			}
			if customCreate && op.State == "pending" {
				op.State, op.UpdatedAt = "running", s.now()
				if err := put(tx, "operation", op.ID, op); err != nil {
					return err
				}
			}
			c.Operation = op
			for _, m := range b.Mounts {
				p, e := get[protocol.StorageProfile](tx, "storage", m.Dataset)
				// Cleanup can recover from the node journal even when an old
				// control database has already released the profile.
				if errors.Is(e, sql.ErrNoRows) && (op.Action == "delete-compute" || op.Action == "stop" || op.Action == "force-stop") {
					continue
				}
				if e != nil {
					return e
				}
				if !s.inProject(a, p.Project) {
					return databaseUnavailable()
				}
				c.StorageProfiles = append(c.StorageProfiles, p)
			}
			out.Commands = append(out.Commands, c)
		}
		if changed {
			for i, b := range out.Sandboxes {
				out.Sandboxes[i] = byID[b.ID]
			}
			// Include this dispatch's grant revocations and workload changes
			// in the same response, never a mixture of two snapshots.
			updated, err := listKinds(tx, "revoked-grant", "managed-process", "workload-credential")
			if err != nil {
				return err
			}
			out.RevokedGrants, err = s.nodeRevokedGrants(tx, a, updated, byID)
			if err != nil {
				return err
			}
			out.PolicyRevision, err = policyRevision(tx)
			if err != nil {
				return err
			}
			return s.addWorkloadCommands(&out, byID, updated)
		}
		return s.addWorkloadCommands(&out, byID, objects)
	})
	if e != nil {
		return e
	}
	for _, id := range clearPorts {
		delete(s.sshReports, id)
		delete(s.listeningPorts, id)
	}
	bindAgentKernels(*a.node, &out)
	write(w, 200, out)
	return nil
}
func (s *Server) report(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.Report
	if e := read(r, &req); e != nil {
		return e
	}
	lease, err := s.checkNodeLease(*a.node, req.InstanceID, strconv.FormatInt(req.LeaseEpoch, 10))
	if err != nil {
		return err
	}
	if len(req.Results) > 100 || len(req.Observations) > 1000 || len(req.Capabilities) > 16 {
		return fail(400, "invalid_request", "report too large")
	}
	if len(req.Address) > 16384 || len(req.PeerKey) > 512 {
		return fail(400, "invalid_request", "invalid transport identity")
	}
	n := *a.node
	n.LastSeen = s.now()
	if req.Status != nil {
		if (req.Status.WarmPool != nil && req.Status.WarmPool.Validate() != nil) ||
			(req.Status.CoWMode != "" && !protocol.ValidCoWMode(protocol.CoWMode(req.Status.CoWMode))) {
			return fail(400, "invalid_status", "invalid warm pool or disk mode")
		}
		if path := req.Status.TransportPath; path != nil && path.Validate() != nil {
			return fail(400, "invalid_status", "invalid transport path status")
		}
		if err := validateNodeStatus(*req.Status, n.Limits); err != nil {
			return err
		}
		status := *req.Status
		status.AgentVersion = component.Version(status.AgentVersion)
		status.CheckedAt = s.now()
		n.Status = &status
	}
	if req.Capabilities != nil {
		for _, c := range req.Capabilities {
			if err := validateTopology(c.Topology); err != nil {
				return err
			}
			if c.ResourceLimits != nil {
				if err := c.ResourceLimits.Validate(); err != nil {
					return fail(400, "invalid_status", err.Error())
				}
			}
		}
		n.Capabilities = req.Capabilities
	}
	// Reports describe current transport availability. Empty address and peer
	// explicitly clear a previous listener after a lifecycle-only restart.
	n.Address = req.Address
	n.PeerKey = req.PeerKey
	if a.node.PeerKey != n.PeerKey || a.node.Address != n.Address {
		n.AccessVerifiedAt, n.AccessLeaseEpoch = time.Time{}, 0
	}
	if req.Address != "" || req.PeerKey != "" {
		if req.Address == "" || req.PeerKey == "" {
			return fail(400, "invalid_request", "address and peer key must be reported together")
		}
		if err := transport.ValidateAddress(req.Address, req.PeerKey); err != nil {
			return fail(400, "invalid_request", "transport address does not match peer identity")
		}
		n.Address = req.Address
		n.PeerKey = req.PeerKey
	}
	portUpdates := map[string]sandboxListeningPorts{}
	var staleSSH []string
	trackSSH := func(b protocol.Sandbox) {
		if rep, ok := s.sshReports[b.ID]; ok && !rep.matchesSandbox(b) {
			staleSSH = append(staleSSH, b.ID)
		}
	}
	e := s.tx(func(tx *storeTx) error {
		if n.OwnerKind == "project" {
			lease.ExpiresAt = s.now().Add(nodeLeaseTTL)
			if err := put(tx, "node-lease", n.ID, lease); err != nil {
				return err
			}
		}
		if req.Status != nil {
			if err := s.warmPool.OnNodeStatus(tx, n); err != nil {
				return err
			}
		}
		appliedResults := map[string]bool{}
		var quotaBatch reportQuotaBatch
		if batcher, ok := s.tenant.(reportQuotaBatcher); ok {
			runningIDs := make([]string, 0, len(req.Results)+len(req.Observations))
			for _, res := range req.Results {
				if res.Runtime.State == "running" && res.Runtime.ID != "" {
					runningIDs = append(runningIDs, res.Runtime.ID)
				}
			}
			for _, obs := range req.Observations {
				if obs.Runtime.State == "running" && obs.SandboxID != "" {
					runningIDs = append(runningIDs, obs.SandboxID)
				}
			}
			quotaBatch = batcher.BeginReportQuota(s.projectOf(n.Project), runningIDs)
		}
		var pendingStartupLoaded bool
		pendingStartup := map[string]int64{}
		activeStartupRevision := func(sandboxID string) (int64, error) {
			if !pendingStartupLoaded {
				candidates := map[string]struct{}{}
				for _, obs := range req.Observations {
					if obs.SandboxID != "" && (obs.Runtime.State == "absent" || obs.Runtime.State == "stopped" || obs.Runtime.State == "deleted" || obs.Runtime.State == "failed") {
						candidates[obs.SandboxID] = struct{}{}
					}
				}
				if len(candidates) > 0 {
					loaded, err := loadActiveStartupRevisions(tx, n.ID, candidates)
					if err != nil {
						return 0, err
					}
					pendingStartup = loaded
				}
				pendingStartupLoaded = true
			}
			return pendingStartup[sandboxID], nil
		}
		if a.node.PeerKey != "" && a.node.PeerKey != n.PeerKey {
			grants, e := list[protocol.Grant](tx, "grant")
			if e != nil {
				return e
			}
			for _, g := range grants {
				if (g.SourceNodeID == n.ID || g.TargetNodeID == n.ID) && s.now().Before(g.ExpiresAt) {
					if e = s.revokeGrant(tx, g.ID); e != nil {
						return e
					}
				}
			}
			if e = bumpPolicy(tx); e != nil {
				return e
			}
		}
		if e := put(tx, "node", n.ID, n); e != nil {
			return e
		}
		for _, res := range req.Results {
			op, e := get[protocol.Operation](tx, "operation", res.OperationID)
			if e != nil || !s.inProject(a, op.Project) || op.NodeID != n.ID {
				return fail(403, "forbidden", "operation does not belong to node")
			}
			b, e := get[protocol.Sandbox](tx, "sandbox", op.SandboxID)
			if e != nil {
				return e
			}
			if !s.inProject(a, b.Project) || b.NodeID != n.ID || res.Runtime.ID != b.ID {
				return fail(403, "forbidden", "runtime does not match operation")
			}
			if b.WorkDiskPolicy == protocol.Ephemeral && b.LeasePhase != protocol.LeaseActive {
				continue
			}
			if op.ExpectedRevision != b.Revision {
				continue
			}
			if op.State == "succeeded" || op.State == "failed" || op.State == "cancelled" {
				continue
			}
			if res.State != "running" && res.State != "succeeded" && res.State != "failed" && res.State != "unknown" {
				return fail(400, "invalid_request", "invalid operation result state")
			}
			if !validRuntime(res.Runtime) {
				return fail(400, "invalid_request", "invalid runtime state")
			}
			restore := op.Action == "create" && b.FromSnapshotID != ""
			if b.FromSnapshotID != "" && res.Runtime.Ready && !(restore && res.State == "succeeded") {
				if ok, err := restoreConfirmed(tx, b); err != nil {
					return err
				} else if !ok {
					return fail(409, "state_conflict", "unconfirmed restore cannot be ready")
				}
			}
			if op.Action == "snapshot-create" {
				if err := s.recordSnapshot(tx, b, op, res); err != nil {
					return err
				}
				continue
			}
			if res.Snapshot != nil && (!restore || res.Snapshot.SnapshotID != b.FromSnapshotID) {
				return fail(400, "invalid_request", "unexpected snapshot result")
			}
			if restore && res.State == "succeeded" && res.Snapshot == nil {
				return fail(409, "state_conflict", "missing snapshot restore confirmation")
			}
			if res.State == "succeeded" && !matchesDesired(b, res.Runtime) {
				return fail(409, "state_conflict", "successful result does not satisfy desired lifecycle and readiness")
			}
			if op.Action == "resize" {
				if op.State == "pending" || op.Resize == nil {
					return fail(409, "state_conflict", "resize result requires a dispatched resource request")
				}
				if res.State == "succeeded" {
					if res.Resized != *op.Resize {
						return fail(409, "state_conflict", "node did not confirm the requested CPU and RAM")
					}
					b.Resources = op.Resize.Apply(b.Resources)
				}
			}
			if b.Desired != "running" && (res.Runtime.State == "stopped" || res.Runtime.State == "deleted" || res.Runtime.State == "absent") {
				if err := s.updateSandboxProcesses(tx, b.ID, "stopped", "SandboxUnavailable"); err != nil {
					return err
				}
				if err := s.revokeWorkload(tx, b.ID, ""); err != nil {
					return err
				}
			}
			if restore {
				if expired, err := s.expireRestoreOnReport(tx, b, op); err != nil {
					return err
				} else if expired {
					continue
				}
			}
			op.State = res.State
			op.Error = res.Error
			op.UpdatedAt = s.now()
			if restore && (res.State == "failed" || res.State == "succeeded") {
				if res.State == "succeeded" {
					if err := put(tx, "restore-confirmed", b.WorkDiskID, b.FromSnapshotID); err != nil {
						return err
					}
				}
				if err := s.snapshots.ReleaseRestore(tx, op); err != nil {
					return err
				}
			}
			applyRuntime(&b, res.Runtime)
			b.UpdatedAt = s.now()
			if (op.Action == "create" || op.Action == "start") && res.State == "failed" && b.Observed != "running" {
				b.VolumeWriterEpoch = 0
				if err := s.closeRun(tx, b, "failed", b.UpdatedAt); err != nil {
					return err
				}
				if quotaBatch != nil {
					quotaBatch.MarkReleased(b.ID)
				}
			} else {
				startupPending := (op.Action == "create" || op.Action == "start") &&
					(res.State == "running" || res.State == "unknown")
				keepPendingQuota := startupPending && b.Desired == "running" && (b.Observed == "absent" || b.Observed == "stopped")
				retireStoppedVolume(&b, startupPending)
				if err := s.recordRuntimeWithQuota(tx, b, res.State == "succeeded", b.UpdatedAt, quotaBatch, keepPendingQuota); err != nil {
					return err
				}
			}
			if e = put(tx, "operation", op.ID, op); e != nil {
				return e
			}
			if e = put(tx, "sandbox", b.ID, b); e != nil {
				return e
			}
			trackSSH(b)
			appliedResults[b.ID] = true
			if b.Observed != "running" || b.Desired != "running" || b.Readiness != "ready" || b.AccessRevoked || b.BootID == "" {
				portUpdates[b.ID] = sandboxListeningPorts{}
			}
			if e = s.audit(tx, n.ID, "operation."+res.State, op.ID); e != nil {
				return e
			}
		}
		for _, obs := range req.Observations {
			b, e := get[protocol.Sandbox](tx, "sandbox", obs.SandboxID)
			if e != nil || !s.inProject(a, b.Project) || b.NodeID != n.ID || obs.Runtime.ID != b.ID {
				return fail(403, "forbidden", "observation does not belong to node")
			}
			if obs.Generation != b.Generation || obs.Revision != b.Revision {
				continue
			}
			if b.WorkDiskPolicy == protocol.Ephemeral && b.LeasePhase != protocol.LeaseActive {
				if b.LeaseSettled() && (obs.Runtime.State != "deleted" || obs.Runtime.Ready || obs.TeardownReceipt != nil && (!validTeardown(b, obs.TeardownReceipt) || obs.TeardownReceipt.ProjectQuotaState != "")) {
					// Preserve the original terminal receipt and retain contradictory evidence separately.
					if err := put(tx, "ephemeral-conflict", b.ID, true); err != nil {
						return err
					}
				}
				if err := s.recordTeardown(tx, b, obs); err != nil {
					return err
				}
				continue
			}
			// A result can race an older observation from the same command
			// revision. The applied result is authoritative for this report.
			if appliedResults[b.ID] {
				continue
			}
			if !validRuntime(obs.Runtime) {
				return fail(400, "invalid_request", "invalid runtime observation")
			}
			if b.Observed == "deleted" {
				continue
			}
			// Once stop/delete has been confirmed at this revision, a late or
			// uncertain observation for the same revision must not regress state
			// or resurrect a released quota reservation.
			if (b.Desired == "stopped" && b.Observed == "stopped" && (obs.Runtime.State == "running" || obs.Runtime.State == "unknown")) ||
				(b.Desired == "deleted" && b.Observed == "absent" && (obs.Runtime.State == "running" || obs.Runtime.State == "unknown")) {
				continue
			}
			if obs.Runtime.Ready && b.FromSnapshotID != "" {
				if ok, err := restoreConfirmed(tx, b); err != nil {
					return err
				} else if !ok {
					obs.Runtime.Ready = false
					if obs.Runtime.Reason == "" {
						obs.Runtime.Reason = "SnapshotRestoreIncomplete"
					}
				}
			}
			if !b.AccessRevoked && b.BootID != "" && obs.Runtime.BootID != "" && b.BootID != obs.Runtime.BootID && obs.Runtime.State == "running" {
				if b.Reason != "UnexpectedGuestRestart" {
					if err := s.metering.OnSandboxWindowClose(tx, b, "UnexpectedGuestRestart", s.now()); err != nil {
						return err
					}
					if e = s.revokeWorkload(tx, b.ID, ""); e != nil {
						return e
					}
					if e = s.updateSandboxProcesses(tx, b.ID, "stopped", "UnexpectedGuestRestart"); e != nil {
						return e
					}
					grants, e := list[protocol.Grant](tx, "grant")
					if e != nil {
						return e
					}
					for _, g := range grants {
						if (g.SourceSandboxID == b.ID || g.TargetSandboxID == b.ID) && s.now().Before(g.ExpiresAt) {
							if e = s.revokeGrant(tx, g.ID); e != nil {
								return e
							}
						}
					}
					if e = bumpPolicy(tx); e != nil {
						return e
					}
					if e = s.audit(tx, n.ID, "sandbox.unexpected-restart", b.ID); e != nil {
						return e
					}
				}
				b.Readiness = "degraded"
				b.Reason = "UnexpectedGuestRestart"
				b.UpdatedAt = s.now()
				if e = put(tx, "sandbox", b.ID, b); e != nil {
					return e
				}
				trackSSH(b)
				portUpdates[b.ID] = sandboxListeningPorts{}
				continue
			}
			if (obs.Runtime.State == "stopped" || obs.Runtime.State == "absent" || obs.Runtime.State == "deleted") && (b.Observed == "running" || b.Desired != "running") && b.Observed != obs.Runtime.State {
				if e = s.revokeWorkload(tx, b.ID, ""); e != nil {
					return e
				}
				if e = s.updateSandboxProcesses(tx, b.ID, "stopped", "SandboxUnavailable"); e != nil {
					return e
				}
			}
			if e = s.applyWorkloadObservation(tx, b, obs); e != nil {
				return e
			}
			wasReady := b.Observed == "running" && b.Readiness == "ready" && b.BootID != ""
			applyRuntime(&b, obs.Runtime)
			if b.Desired != "running" {
				b.Readiness = "notready"
			}
			b.UpdatedAt = s.now()
			startupPending := false
			if b.Desired == "running" && (b.Observed == "absent" || b.Observed == "stopped" ||
				b.VolumeWriterEpoch != 0 && (b.Observed == "deleted" || b.Observed == "failed")) {
				rev, err := activeStartupRevision(b.ID)
				if err != nil {
					return err
				}
				startupPending = rev == b.Revision
			}
			keepPendingQuota := startupPending && (b.Observed == "absent" || b.Observed == "stopped")
			retireStoppedVolume(&b, startupPending)
			if err := s.recordRuntimeWithQuota(tx, b, !wasReady, b.UpdatedAt, quotaBatch, keepPendingQuota); err != nil {
				return err
			}
			if e = put(tx, "sandbox", b.ID, b); e != nil {
				return e
			}
			trackSSH(b)
			if b.Observed == "running" && b.Desired == "running" && b.Readiness == "ready" && !b.AccessRevoked && b.BootID != "" && obs.Workload != nil && len(obs.Workload.ListeningPorts) > 0 {
				portUpdates[b.ID] = sandboxListeningPorts{
					bootID:     b.BootID,
					nodeID:     n.ID,
					leaseEpoch: lease.Epoch,
					observedAt: s.now(),
					ports:      protocol.SanitizeListeningPorts(obs.Workload.ListeningPorts, b.NetworkPolicy),
				}
			} else {
				portUpdates[b.ID] = sandboxListeningPorts{}
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	if n.OwnerKind == "project" {
		s.setNodeLease(n.ID, lease)
	}
	if a.node.PeerKey != n.PeerKey {
		s.evictNodeSSHReports(n.ID)
	}
	for _, id := range staleSSH {
		delete(s.sshReports, id)
	}
	for id, update := range portUpdates {
		if len(update.ports) == 0 || update.bootID == "" {
			delete(s.listeningPorts, id)
		} else {
			if s.listeningPorts == nil {
				s.listeningPorts = map[string]sandboxListeningPorts{}
			}
			s.listeningPorts[id] = update
		}
	}
	s.sweepExpiredListeningPorts()
	write(w, 200, protocol.ReportReceipt{Accepted: true, NodeID: n.ID, InstanceID: lease.InstanceID, LeaseEpoch: lease.Epoch, LeaseExpiresAt: lease.ExpiresAt, ServerTime: s.now(), AccessLeaseEpoch: n.AccessLeaseEpoch})
	return nil
}
func validRuntime(v protocol.RuntimeState) bool {
	switch v.State {
	case "absent", "provisioning", "starting", "running", "stopping", "stopped", "deleting", "deleted", "failed", "unknown":
		return !v.Ready || (v.State == "running" && v.BootID != "")
	default:
		return false
	}
}

// loadActiveStartupRevisions checks startup reservations and credential
// delivery against persisted operations, pre-filtering
// raw JSON bytes by node, action, active state (pending/running/unknown, matching
// command redispatch) and candidate sandbox IDs before unmarshalling.
func loadActiveStartupRevisions(q querier, nodeID string, sandboxIDs map[string]struct{}) (map[string]int64, error) {
	out := map[string]int64{}
	if len(sandboxIDs) == 0 {
		return out, nil
	}
	nodeNeedle, err := json.Marshal(nodeID)
	if err != nil {
		return nil, err
	}
	candidateNeedles := make([][]byte, 0, len(sandboxIDs))
	for id := range sandboxIDs {
		quoted, err := json.Marshal(id)
		if err != nil {
			return nil, err
		}
		candidateNeedles = append(candidateNeedles, quoted)
	}
	rows, err := q.Query("SELECT data FROM objects WHERE kind='operation'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if !bytes.Contains(raw, nodeNeedle) {
			continue
		}
		if !bytes.Contains(raw, []byte(`"create"`)) && !bytes.Contains(raw, []byte(`"start"`)) {
			continue
		}
		if !bytes.Contains(raw, []byte(`"pending"`)) && !bytes.Contains(raw, []byte(`"running"`)) && !bytes.Contains(raw, []byte(`"unknown"`)) {
			continue
		}
		matchedSandbox := false
		for _, needle := range candidateNeedles {
			if bytes.Contains(raw, needle) {
				matchedSandbox = true
				break
			}
		}
		if !matchedSandbox {
			continue
		}
		var op queuedOperation
		if err := json.Unmarshal(raw, &op); err != nil {
			continue
		}
		if _, ok := sandboxIDs[op.SandboxID]; !ok {
			continue
		}
		if op.NodeID == nodeID && !op.Deferred &&
			operationOutstanding(op.State) &&
			(op.Action == "create" || op.Action == "start") {
			if op.ExpectedRevision > out[op.SandboxID] {
				out[op.SandboxID] = op.ExpectedRevision
			}
		}
	}
	return out, rows.Err()
}
func matchesDesired(b protocol.Sandbox, v protocol.RuntimeState) bool {
	switch b.Desired {
	case "running":
		return v.State == "running" && v.Ready && v.BootID != ""
	case "stopped":
		return v.State == "stopped" && !v.Ready
	case "deleted":
		return v.State == "deleted" && !v.Ready
	}
	return false
}
func applyRuntime(b *protocol.Sandbox, v protocol.RuntimeState) {
	if b.WorkDiskPolicy == protocol.Ephemeral && b.LeasePhase == protocol.LeaseActive && v.State == "running" {
		b.WorkDiskState = protocol.DiskAllocated
	}
	b.Observed = v.State
	b.Reason = v.Reason
	if v.Ready {
		b.Readiness = "ready"
	} else if v.State == "running" {
		b.Readiness = "degraded"
	} else {
		b.Readiness = "notready"
	}
	if v.BootID != "" {
		b.BootID = v.BootID
	}
	if v.Unclean {
		b.Reason = "UncleanShutdown: " + v.Reason
	}
	if b.AccessRevoked {
		b.Readiness = "notready"
		b.Reason = "AccessRevoked"
		if v.Reason == "StorageCleanupIncomplete" {
			b.Reason = v.Reason
		}
	}
}
