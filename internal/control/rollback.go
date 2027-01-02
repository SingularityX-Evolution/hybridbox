package control

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

const freezeKey = "ephemeral_rollback_v1"

type admissionFence struct {
	Mode     string `json:"mode"`
	Epoch    uint64 `json:"epoch"`
	Verified string `json:"verified,omitempty"`
}

func validSnapshot(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil
}

func parseFence(raw string) (admissionFence, error) {
	var f admissionFence
	if json.Unmarshal([]byte(raw), &f) != nil || f.Epoch == 0 || (f.Mode != "open" && f.Mode != "frozen") || f.Verified != "" && (f.Mode != "frozen" || !validSnapshot(f.Verified)) {
		return f, errors.New("invalid admission fence")
	}
	return f, nil
}

// Lock a row that exists even before the first freeze. The singleton control
// writer also holds Server.mu (or the exclusive offline database lock).
func lockFence(tx *storeTx) (admissionFence, error) {
	var f admissionFence
	res, err := tx.Exec("UPDATE settings SET value=value WHERE key='policy_revision'")
	if err != nil {
		return f, err
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return f, errors.New("missing policy revision")
	}
	var raw string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", freezeKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	return parseFence(raw)
}

func storeFence(tx *storeTx, f admissionFence) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", freezeKey, string(raw))
	return err
}

func rollbackFailure(id, reason string) *protocol.RollbackReport {
	r := new(protocol.RollbackReport)
	r.Block(id, reason)
	return r
}

func validTeardown(b protocol.Sandbox, r *protocol.TeardownReceipt) bool {
	return r != nil && b.AlertCode == "" && r.NodeReleased() && r.SandboxID == b.ID && r.SandboxGeneration == b.Generation && r.NodeID == b.NodeID && r.Project == b.Project && r.WorkDiskID == b.WorkDiskID && r.LeaseID == b.LeaseID && r.LeaseEpoch == b.LeaseEpoch &&
		r.LimaInstanceName == runtimeutil.ShortID("s", b.ID) && r.LimaDiskName == runtimeutil.ShortID("w", b.WorkDiskID)
}

func macTarget(n protocol.Node) bool {
	if n.Status != nil && (n.Status.Platform == "darwin" || n.Status.EphemeralUsage != nil || n.Status.EphemeralWorkDiskSupported) {
		return true
	}
	for _, c := range n.Capabilities {
		if c.Runtime == "mac-vz" && (c.Available || c.EphemeralWorkDiskSupported) {
			return true
		}
	}
	return false
}

func validSetting(v settingRow) bool {
	switch v.Key {
	case "project", "oidc_issuer", "oidc_client":
		return v.Value != ""
	case "policy_revision", "personal_quota_v1":
		n, e := strconv.ParseInt(v.Value, 10, 64)
		return e == nil && n > 0
	case "workload_pki_identity":
		var id workloadPKIIdentity
		return json.Unmarshal([]byte(v.Value), &id) == nil && id.TrustDomain != ""
	case "remote_provider_identity":
		var id []string
		return json.Unmarshal([]byte(v.Value), &id) == nil && len(id) == 3
	default:
		return json.Valid([]byte(v.Value)) && strings.TrimSpace(v.Value) != "null"
	}
}

// Analyze the same sorted, portable rows in SQL preflight and offline restore.
// No bearer tokens, credentials or object payloads appear in diagnostics.
func inspectRollback(d databaseDump, now time.Time, nodeID, runtimeSnapshot string, portable bool) (*protocol.RollbackReport, admissionFence) {
	r := &protocol.RollbackReport{Blockers: []protocol.RollbackBlock{}}
	var fence admissionFence
	settings := map[string]bool{}
	var evidence []settingRow
	for _, v := range d.Settings {
		if settings[v.Key] {
			r.Block(v.Key, "state_unreadable")
		}
		settings[v.Key] = true
		if v.Key == freezeKey {
			var err error
			fence, err = parseFence(v.Value)
			if err != nil {
				r.Block(freezeKey, "state_unreadable")
			}
		} else {
			if !validSetting(v) {
				r.Block(v.Key, "state_unreadable")
			}
			evidence = append(evidence, v)
		}
	}
	if !settings["policy_revision"] {
		r.Block("policy_revision", "state_unreadable")
	}
	r.Epoch, r.Frozen = fence.Epoch, fence.Mode == "frozen"
	nodes := map[string]protocol.Node{}
	targets := map[string]bool{}
	leases := map[string]protocol.Sandbox{}
	var ops []protocol.Operation
	commands := map[string]protocol.Command{}
	var conflicts []string
	required := r.Frozen
	for _, o := range d.Objects {
		if !json.Valid(o.Data) || strings.TrimSpace(string(o.Data)) == "null" {
			r.Block("objects", "state_unreadable")
			continue
		}
		switch o.Kind {
		case "sandbox":
			var b protocol.Sandbox
			if json.Unmarshal(o.Data, &b) != nil || b.ID == "" || b.ID != o.ID {
				r.Block(o.ID, "state_unreadable")
				continue
			}
			if nodeID != "" && b.NodeID != "" && b.NodeID != nodeID {
				continue
			}
			if !b.LeaseEvidence() {
				// Distinguish ordinary disks from an explicitly empty, damaged lease.
				var fields map[string]json.RawMessage
				if json.Unmarshal(o.Data, &fields) != nil {
					r.Block(o.ID, "state_unreadable")
					continue
				}
				suspect := false
				for key := range fields {
					if strings.HasPrefix(key, "lease_") || key == "work_disk_policy" || key == "work_disk_state" || key == "teardown_receipt" {
						suspect = true
						break
					}
				}
				if !suspect {
					continue
				}
			}
			required = true
			leases[b.ID] = b
			targets[b.NodeID] = true
			if !b.HasWorkDiskLease() || !b.LeaseSettled() || b.LeaseExpired != (b.LeasePhase == protocol.LeaseExpired) || b.WorkDiskState != protocol.DiskDeleted || b.Desired != "deleted" || b.Observed != "deleted" || !b.AccessRevoked {
				r.Block(b.ID, "lease_unsettled")
			} else if !validTeardown(b, b.TeardownReceipt) || b.TeardownReceipt.ProjectQuotaState != "released" {
				r.Block(b.ID, "receipt_invalid")
			}
		case "node":
			var n protocol.Node
			if json.Unmarshal(o.Data, &n) != nil || n.ID == "" || n.ID != o.ID {
				r.Block(o.ID, "state_unreadable")
				continue
			}
			if nodeID != "" && n.ID != nodeID {
				continue
			}
			nodes[n.ID] = n
			if macTarget(n) {
				targets[n.ID] = true
			}
			if n.Status != nil && (n.Status.EphemeralWorkDiskSupported || n.Status.EphemeralUsage != nil) {
				required = true
			}
			for _, c := range n.Capabilities {
				if c.EphemeralWorkDiskSupported {
					required = true
				}
			}
		case "operation":
			var op protocol.Operation
			if json.Unmarshal(o.Data, &op) != nil || op.ID == "" || op.ID != o.ID {
				r.Block(o.ID, "state_unreadable")
				continue
			}
			ops = append(ops, op)
		case "ephemeral-conflict":
			conflicts = append(conflicts, o.ID)
		case "command":
			var c protocol.Command
			if json.Unmarshal(o.Data, &c) != nil {
				r.Block(o.ID, "state_unreadable")
			} else {
				commands[o.ID] = c
			}
		}
	}
	for id, c := range commands {
		_, byBox := leases[c.Sandbox.ID]
		_, byOp := leases[c.Operation.SandboxID]
		if byBox || byOp || c.Sandbox.LeaseEvidence() && (nodeID == "" || c.Sandbox.NodeID == "" || nodeID == c.Sandbox.NodeID) {
			required = true
			r.Block(id, "pending_command")
		}
	}
	for _, id := range conflicts {
		if _, ok := leases[id]; ok || nodeID == "" {
			r.Block(id, "receipt_conflict")
		}
	}
	for _, op := range ops {
		if _, ok := leases[op.SandboxID]; ok && op.State != "succeeded" && op.State != "failed" && op.State != "cancelled" {
			r.Block(op.ID, "pending_operation")
		}
	}
	released := map[string]bool{}
	quota := d.Tables["quota_reservations"]
	for _, row := range quota {
		if len(row) != 9 {
			r.Block("quota_reservations", "state_unreadable")
			continue
		}
		b, ok := leases[row[0]]
		if !ok {
			continue
		}
		if released[b.ID] || row[1] != b.OrgID || row[2] != b.Project || row[3] != b.Owner || row[4] != "released" {
			r.Block(b.ID, "quota_not_released")
		}
		released[b.ID] = true
	}
	for id := range leases {
		if !released[id] {
			r.Block(id, "quota_missing")
		}
	}
	r.Leases = len(leases)
	// Legacy portable backups and non-Mac handovers have no lease contract.
	if portable && !required {
		return r, fence
	}
	if nodeID != "" {
		targets[nodeID] = true
	}
	if !r.Frozen {
		r.Block("control", "admission_open")
	}
	for id := range targets {
		n, ok := nodes[id]
		r.Nodes++
		if !ok || n.Status == nil || n.Status.EphemeralUsage == nil {
			r.Block(id, "node_report_missing")
			continue
		}
		status := n.Status
		usage := status.EphemeralUsage
		if status.CheckedAt.After(now.Add(time.Second)) || now.Sub(status.CheckedAt) > nodeLeaseTTL || now.Sub(n.LastSeen) > nodeLeaseTTL || n.LastSeen.After(now.Add(time.Second)) {
			r.Block(id, "node_report_stale")
		}
		if !validSnapshot(usage.Snapshot) || usage.Slots == nil || usage.DiskBytes == nil || status.Platform != "darwin" || !status.EphemeralWorkDiskSupported || status.Phase != "ready" && status.Phase != "notready" && !(status.Phase == "blocked" && status.Reason == "node transport is not configured") {
			r.Block(id, "node_report_invalid")
		} else if *usage.Slots != 0 || *usage.DiskBytes != 0 {
			r.Block(id, "node_contribution")
		}
		if nodeID != "" && (runtimeSnapshot == "" || runtimeSnapshot != usage.Snapshot) {
			r.Block(id, "runtime_changed")
		}
		for _, b := range leases {
			if b.NodeID == id && (n.Project != b.Project || status.CheckedAt.Before(b.UpdatedAt) || b.TeardownReceipt != nil && status.CheckedAt.Add(time.Second).Before(b.TeardownReceipt.VerifiedAt)) {
				r.Block(b.ID, "receipt_conflict")
			}
		}
	}
	// Include heartbeat times, operations, node leases and the admission epoch.
	// Exclude the saved verification itself so a retry is idempotent.
	raw, err := json.Marshal([]any{r.Epoch, nodeID, d.Objects, evidence, quota})
	if err != nil {
		r.Block("control", "state_unreadable")
	} else {
		r.Snapshot = digestBytes(raw)
	}
	if portable && (fence.Verified == "" || fence.Verified != r.Snapshot) {
		r.Block("control", "snapshot_changed")
	}
	return r, fence
}

func guardRelease(tx *storeTx, n protocol.Node, req protocol.RollbackRequest, now time.Time) error {
	d, err := readDump(tx)
	if err != nil {
		return rollbackFailure(n.ID, "state_unreadable")
	}
	report, _ := inspectRollback(d, now, n.ID, req.RuntimeSnapshot, false)
	if !macTarget(n) && report.Leases == 0 && req.RuntimeSnapshot == "" {
		for _, block := range report.Blockers {
			if block.Reason != "admission_open" && block.Reason != "node_report_missing" {
				return rollbackFailure(n.ID, block.Reason)
			}
		}
		return nil
	}
	if req.Snapshot == "" || report.Snapshot != req.Snapshot {
		report.Block(n.ID, "snapshot_changed")
	}
	return report.Err()
}

func checkPortable(d databaseDump) error {
	r, _ := inspectRollback(d, time.Now(), "", "", true)
	return r.Err()
}

func rollbackCheck(db *storeDB, now func() time.Time, action, nodeID string, req protocol.RollbackRequest) *protocol.RollbackReport {
	failure := rollbackFailure("control", "state_unreadable")
	tx, err := db.Begin()
	if err != nil {
		return failure
	}
	defer tx.Rollback()
	f, err := lockFence(tx)
	if err != nil {
		return failure
	}
	if action == "freeze" || action == "resume" {
		mode := "frozen"
		if action == "resume" {
			mode = "open"
		}
		if f.Mode != mode {
			if f.Epoch == ^uint64(0) {
				return failure
			}
			f = admissionFence{Mode: mode, Epoch: f.Epoch + 1}
			if storeFence(tx, f) != nil {
				return failure
			}
		}
		if tx.Commit() != nil {
			return failure
		}
		return &protocol.RollbackReport{Epoch: f.Epoch, Frozen: mode == "frozen", Blockers: []protocol.RollbackBlock{}}
	}
	d, err := readDump(tx)
	if err != nil {
		return failure
	}
	r, _ := inspectRollback(d, now(), nodeID, req.RuntimeSnapshot, false)
	if action == "verify" {
		if req.Snapshot == "" || req.Snapshot != r.Snapshot {
			r.Block("control", "snapshot_changed")
		}
		if r.Err() == nil {
			if nodeID == "" {
				f.Verified = r.Snapshot
				if storeFence(tx, f) != nil || tx.Commit() != nil {
					return failure
				}
			}
			r.Verified = true
		}
	} else if action != "preflight" {
		r.Block("control", "invalid_action")
	}
	return r
}

func (s *Server) rollbackHTTP(w http.ResponseWriter, r *http.Request, a actor, action string, device bool) error {
	nodeID := ""
	if device {
		if a.node == nil || (action != "preflight" && action != "verify") {
			return fail(403, "forbidden", "device preflight required")
		}
		nodeID = a.node.ID
	} else {
		role, err := s.tenant.MemberRole(s.store.db, s.cfg.Project, a.subject)
		if err != nil {
			return rollbackFailure("control", "state_unreadable")
		}
		if a.node != nil || a.relayReporter || role != "owner" {
			return fail(403, "forbidden", "active root project owner required")
		}
	}
	var req protocol.RollbackRequest
	if err := read(r, &req); err != nil {
		return err
	}
	result := rollbackCheck(s.store.db, s.now, action, nodeID, req)
	status := 200
	if result.Err() != nil {
		status = 409
	}
	write(w, status, result)
	return nil
}

// RollbackDatabase requires the existing exclusive writer lock. It never
// creates a new SQLite inventory as a substitute for missing state.
func RollbackDatabase(state, config, action, snapshot string) *protocol.RollbackReport {
	failure := rollbackFailure("control", "state_unreadable")
	if checkDatabasePaths(state, config) != nil || config == "" && requireSQLiteState(state) != nil {
		return failure
	}
	st, err := openRollbackStore(state, config)
	if err != nil {
		var blocked *protocol.RollbackReport
		if errors.As(err, &blocked) {
			return blocked
		}
		return failure
	}
	defer st.close()
	if st.verifyIdentityFiles(state, false) != nil {
		return failure
	}
	return rollbackCheck(st.db, time.Now, action, "", protocol.RollbackRequest{Snapshot: snapshot})
}
