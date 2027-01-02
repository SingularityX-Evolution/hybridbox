package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const adminRollback = "/v1/admin/ephemeral-rollback/"
const selfRollback = "/v1/nodes/self/ephemeral-rollback/"

func rollbackAPI(t *testing.T, f *fixture, action, digest string, status int) protocol.RollbackReport {
	t.Helper()
	code, raw := f.request(f.client, f.alice, "POST", adminRollback+action, "", protocol.RollbackRequest{Snapshot: digest})
	r := decode[protocol.RollbackReport](t, code, raw, status)
	if status == 409 && (r.Verified || r.Code != "rollback_blocked" || len(r.Blockers) == 0) {
		t.Fatal("unsafe rejection", r)
	}
	t.Logf("guard %s %d %s", action, code, raw)
	return r
}

func expectReason(t *testing.T, r protocol.RollbackReport, code string) {
	t.Helper()
	for _, b := range r.Blockers {
		if b.ID != "" && b.Reason == code {
			return
		}
	}
	t.Fatalf("missing %s in %+v", code, r)
}

func cleanMacStatus() *protocol.NodeStatus {
	return &protocol.NodeStatus{Platform: "darwin", Arch: "arm64", Phase: "notready", AgentVersion: "v0.3.6", Limits: protocol.DefaultNodeLimits(), EphemeralWorkDiskSupported: true,
		EphemeralUsage: &protocol.EphemeralUsage{Snapshot: strings.Repeat("b", 64), Slots: new(int), DiskBytes: new(int64)}}
}

func drained(t *testing.T) (*leaseFixture, protocol.Sandbox) {
	t.Helper()
	h := leaseSetup(t)
	live := h.createLease("rollback")
	closing := h.action(live, "release", 0, 200)
	h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(closing)}})
	h.report(protocol.Report{Status: cleanMacStatus()})
	return h, h.box(live.ID)
}

func TestRollbackAdmissionAndReceipt(t *testing.T) {
	h := leaseSetup(t)
	if code, _ := h.request(h.client, h.bob, "POST", adminRollback+"freeze", "", protocol.RollbackRequest{}); code != 403 {
		t.Fatal(code)
	}
	if code, _ := h.request(h.device, "", "POST", adminRollback+"resume", "", protocol.RollbackRequest{}); code != 403 {
		t.Fatal(code)
	}
	b := h.createLease("held")
	a := rollbackAPI(t, h.fixture, "freeze", "", 200)
	restartTenant(t, h.fixture)
	if f := rollbackAPI(t, h.fixture, "freeze", "", 200); a.Epoch != f.Epoch || !f.Frozen {
		t.Fatal(f)
	}
	for range 2 {
		code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", protocol.NewID("key"), h.spec("denied"))
		if api := decode[protocol.APIError](t, code, data, 409); api.Code != "ephemeral_admission_frozen" {
			t.Fatal(api)
		}
	}
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations", 1)
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM idempotency WHERE scope='create'", 1)
	r := rollbackAPI(t, h.fixture, "preflight", "", 409)
	expectReason(t, r, "lease_unsettled")
	expectReason(t, r, "quota_not_released")
	b = h.action(b, "renew", 1, 200)
	expectReason(t, rollbackAPI(t, h.fixture, "verify", r.Snapshot, 409), "snapshot_changed")
	b = h.action(b, "release", 0, 200)
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "lease_unsettled")
	h.report(protocol.Report{Observations: []protocol.Observation{leaseProof(b)}})
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "node_report_missing")
	h.report(protocol.Report{Status: cleanMacStatus()})
	ok := rollbackAPI(t, h.fixture, "preflight", "", 200)
	for range 2 {
		if v := rollbackAPI(t, h.fixture, "verify", ok.Snapshot, 200); !v.Verified || v.Leases != 1 || v.Nodes != 1 || v.Snapshot != ok.Snapshot {
			t.Fatal(v)
		}
	}
	h.report(protocol.Report{Status: cleanMacStatus()})
	expectReason(t, rollbackAPI(t, h.fixture, "verify", ok.Snapshot, 409), "snapshot_changed")
	pre := rollbackAPI(t, h.fixture, "preflight", "", 200)
	for range 2 {
		if open := rollbackAPI(t, h.fixture, "resume", "", 200); open.Frozen || open.Epoch != a.Epoch+1 {
			t.Fatal(open)
		}
	}
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "admission_open")
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	expectReason(t, rollbackAPI(t, h.fixture, "verify", pre.Snapshot, 409), "snapshot_changed")
	rollbackAPI(t, h.fixture, "resume", "", 200)
	h.createLease("resumed")
}

func TestRollbackProofMatrix(t *testing.T) {
	h, b := drained(t)
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	r := rollbackAPI(t, h.fixture, "preflight", "", 200)
	for name, mutate := range map[string]func(*protocol.Sandbox){
		"missing":       func(b *protocol.Sandbox) { b.TeardownReceipt = nil },
		"sandbox":       func(b *protocol.Sandbox) { b.TeardownReceipt.SandboxID = "other" },
		"disk":          func(b *protocol.Sandbox) { b.TeardownReceipt.WorkDiskID = "other" },
		"generation":    func(b *protocol.Sandbox) { b.TeardownReceipt.SandboxGeneration++ },
		"node":          func(b *protocol.Sandbox) { b.TeardownReceipt.NodeID = "other" },
		"project":       func(b *protocol.Sandbox) { b.TeardownReceipt.Project = "other" },
		"lease":         func(b *protocol.Sandbox) { b.TeardownReceipt.LeaseID = "other" },
		"epoch":         func(b *protocol.Sandbox) { b.TeardownReceipt.LeaseEpoch++ },
		"name":          func(b *protocol.Sandbox) { b.TeardownReceipt.LimaDiskName = "other" },
		"compute":       func(b *protocol.Sandbox) { b.TeardownReceipt.ComputeAbsent = false },
		"absent":        func(b *protocol.Sandbox) { b.TeardownReceipt.WorkDiskAbsent = false },
		"slots":         func(b *protocol.Sandbox) { b.TeardownReceipt.NodeSlotContribution = nil },
		"disk_bytes":    func(b *protocol.Sandbox) { n := int64(1); b.TeardownReceipt.NodeDiskContributionBytes = &n },
		"quota":         func(b *protocol.Sandbox) { b.TeardownReceipt.ProjectQuotaState = "active" },
		"alert":         func(b *protocol.Sandbox) { b.TeardownReceipt.AlertCode = "error" },
		"sandbox_alert": func(b *protocol.Sandbox) { b.AlertCode = "error" },
		"empty":         func(b *protocol.Sandbox) { b.LeasePhase = "" },
		"unknown":       func(b *protocol.Sandbox) { b.WorkDiskState = "corrupt" },
		"quarantined": func(b *protocol.Sandbox) {
			b.LeasePhase = protocol.LeaseQuarantined
			b.WorkDiskState = protocol.DiskRetained
		},
		"damaged_policy": func(b *protocol.Sandbox) { b.WorkDiskPolicy = "" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := b
			receipt := *b.TeardownReceipt
			copy.TeardownReceipt = &receipt
			mutate(&copy)
			saveRollback(t, h.fixture, "sandbox", copy.ID, copy)
			defer saveRollback(t, h.fixture, "sandbox", b.ID, b)
			denied := rollbackAPI(t, h.fixture, "verify", r.Snapshot, 409)
			reason := "receipt_invalid"
			if name == "unknown" || name == "empty" || name == "quarantined" || name == "damaged_policy" {
				reason = "lease_unsettled"
			}
			expectReason(t, denied, reason)
			expectReason(t, denied, "snapshot_changed")
		})
	}
	o := leaseProof(b)
	o.Runtime.State = "running"
	h.report(protocol.Report{Observations: []protocol.Observation{o}})
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "receipt_conflict")
}

func saveRollback(t *testing.T, f *fixture, kind, id string, data any) {
	t.Helper()
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if err := put(f.s.store.db, kind, id, data); err != nil {
		t.Fatal(err)
	}
}

func TestRollbackReportAndQuota(t *testing.T) {
	h, b := drained(t)
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	n, err := get[protocol.Node](h.s.store.db, "node", b.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"slots", "bytes", "stale", "missing", "incomplete", "unreadable", "busy"} {
		t.Run(name, func(t *testing.T) {
			changed := n
			st := *n.Status
			u := *st.EphemeralUsage
			st.EphemeralUsage = &u
			changed.Status = &st
			reason := "node_report_invalid"
			switch name {
			case "slots":
				i := 1
				u.Slots = &i
				reason = "node_contribution"
			case "bytes":
				i := int64(1)
				u.DiskBytes = &i
				reason = "node_contribution"
			case "stale":
				st.CheckedAt = st.CheckedAt.Add(-time.Minute)
				reason = "node_report_stale"
			case "missing":
				changed.Status = nil
				reason = "node_report_missing"
			case "incomplete":
				u.Slots = nil
			case "unreadable":
				u.Snapshot = "no"
			case "busy":
				st.Phase = "busy"
			}
			saveRollback(t, h.fixture, "node", n.ID, changed)
			defer saveRollback(t, h.fixture, "node", n.ID, n)
			expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), reason)
		})
	}
	exec := func(query string) {
		h.s.mu.Lock()
		defer h.s.mu.Unlock()
		if _, err := h.s.store.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE quota_reservations SET state='active'")
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "quota_not_released")
	exec("DELETE FROM quota_reservations")
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "quota_missing")
	saveRollback(t, h.fixture, "operation", "op-stuck", protocol.Operation{ID: "op-stuck", SandboxID: b.ID, NodeID: n.ID, State: "unknown"})
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "pending_operation")
	saveRollback(t, h.fixture, "command", "cmd-ref", protocol.Command{Operation: protocol.Operation{SandboxID: b.ID}})
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "pending_command")
	saveRollback(t, h.fixture, "command", "cmd-stuck", protocol.Command{Sandbox: b})
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "pending_command")
	exec("UPDATE objects SET data='{' WHERE kind='sandbox'")
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "state_unreadable")
	exec("UPDATE settings SET value='{' WHERE key='ephemeral_rollback_v1'")
	expectReason(t, rollbackAPI(t, h.fixture, "resume", "", 409), "state_unreadable")
}

func TestRollbackFreezeRaces(t *testing.T) {
	h := leaseSetup(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make(chan int, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, _ := h.request(h.client, h.alice, "POST", "/v1/sandboxes", protocol.NewID("key"), h.spec(protocol.NewID("race")))
			codes <- code
		}()
	}
	close(start)
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	wg.Wait()
	close(codes)
	count := 0
	for code := range codes {
		if code == 202 {
			count++
		} else if code != 409 {
			t.Fatal(code)
		}
	}
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations", count)
	h.report(protocol.Report{Status: cleanMacStatus()})
	want := 200
	if count > 0 {
		want = 409
	}
	if r := rollbackAPI(t, h.fixture, "preflight", "", want); r.Leases != count {
		t.Fatalf("lost concurrent lease: %+v", r)
	}
	code, _ := h.request(h.client, h.alice, "POST", "/v1/sandboxes", "after-freeze", h.spec("late"))
	if code != 409 {
		t.Fatal(code)
	}
}

func TestRollbackLeaseMutationRace(t *testing.T) {
	h := leaseSetup(t)
	live := h.createLease("race")
	start := make(chan struct{})
	done := make(chan int, 2)
	for _, action := range []string{"release", "renew"} {
		go func() {
			<-start
			req := leaseReq(live)
			if action == "renew" {
				req.TTLSeconds = 30
			}
			code, _ := h.request(h.client, h.alice, "POST", leasePath(live.ID)+"/"+action, "", req)
			done <- code
		}()
	}
	close(start)
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "lease_unsettled")
	for range 2 {
		if code := <-done; code != 200 && code != 409 {
			t.Fatal(code)
		}
	}
	latest := h.box(live.ID)
	if latest.LeaseEpoch != live.LeaseEpoch+1 {
		t.Fatal(latest.LeaseEpoch)
	}
	expectReason(t, rollbackAPI(t, h.fixture, "preflight", "", 409), "lease_unsettled")
}

func TestRollbackHeartbeatRace(t *testing.T) {
	h, _ := drained(t)
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	pre := rollbackAPI(t, h.fixture, "preflight", "", 200)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.report(protocol.Report{Status: cleanMacStatus()})
	}()
	code, _ := h.request(h.client, h.alice, "POST", adminRollback+"verify", "", protocol.RollbackRequest{Snapshot: pre.Snapshot})
	<-done
	if code != 200 && code != 409 {
		t.Fatal(code)
	}
	expectReason(t, rollbackAPI(t, h.fixture, "verify", pre.Snapshot, 409), "snapshot_changed")
}

func TestRollbackStorageExclusion(t *testing.T) {
	h := leaseSetup(t)
	for _, driver := range []string{"juicefs", "ossfs", "layerfs", "sshfs", "nervafs", ""} {
		b := h.spec("external")
		b.SecurityTier = "s1"
		b.Mounts = []protocol.Mount{{Dataset: "managed", Target: "/data/share", Driver: driver, ReadOnly: true}}
		code, data := h.request(h.client, h.alice, "POST", "/v1/sandboxes", protocol.NewID("key"), b)
		if code != 400 && code != 409 && code != 422 {
			t.Fatalf("%s: %d %s", driver, code, data)
		}
	}
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM quota_reservations", 0)
	tenantCount(t, h.fixture, "SELECT COUNT(*) FROM objects WHERE kind='sandbox'", 0)
}

func TestRollbackHandover(t *testing.T) {
	f, c, n, req := pairedHandover(t)
	status := cleanMacStatus()
	rep := protocol.Report{Status: status, InstanceID: req.InstanceID, LeaseEpoch: req.LeaseEpoch}
	post := func(path string, v any, want int) []byte {
		t.Helper()
		code, raw := f.request(c, "", "POST", path, "", v)
		if code != want {
			t.Fatalf("%s: %d want %d: %s", path, code, want, raw)
		}
		return raw
	}
	post("/v1/nodes/self/reports", rep, 200)
	const release = "/v1/nodes/self/lease/release"
	post(release, req, 409)
	rollbackAPI(t, f, "freeze", "", 200)
	req.RuntimeSnapshot = status.EphemeralUsage.Snapshot
	preflight := func() {
		data := post(selfRollback+"preflight", req.RollbackRequest, 200)
		req.Snapshot = decode[protocol.RollbackReport](t, 200, data, 200).Snapshot
	}
	preflight()
	post("/v1/nodes/self/reports", rep, 200)
	post(selfRollback+"verify", req.RollbackRequest, 409)
	post(release, req, 409)
	if l, err := f.s.currentNodeLease(n.ID); err != nil || l.Epoch != req.LeaseEpoch {
		t.Fatal("released on mismatch")
	}
	preflight()
	post(selfRollback+"verify", req.RollbackRequest, 200)
	post(release, req, 200)
	post(release, req, 200)
}

func TestRollbackPortableTransfer(t *testing.T) {
	h, b := drained(t)
	dst := filepath.Join(t.TempDir(), "bundle")
	denied := func() {
		t.Helper()
		if _, err := exportStore(h.s.store, h.cfg.StateDir, dst); err == nil {
			t.Fatal("unguarded export")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("blocked export wrote destination")
		}
		if err := h.s.Backup(dst); err == nil {
			t.Fatal("unguarded sqlite backup")
		}
	}
	denied()
	rollbackAPI(t, h.fixture, "freeze", "", 200)
	pre := rollbackAPI(t, h.fixture, "preflight", "", 200)
	denied()
	rollbackAPI(t, h.fixture, "verify", pre.Snapshot, 200)
	h.report(protocol.Report{Status: cleanMacStatus()})
	denied()
	pre = rollbackAPI(t, h.fixture, "preflight", "", 200)
	rollbackAPI(t, h.fixture, "verify", pre.Snapshot, 200)
	h.http.Close()
	if err := h.s.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := ExportDatabase(h.cfg.StateDir, "", dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = RestoreDatabaseToSQLite(dst, filepath.Join(t.TempDir(), "good")); err != nil {
		t.Fatal(err)
	}
	// A correctly checksummed legacy bundle with a conflicting lease must
	// still fail before creation of the restore destination.
	raw, err := os.ReadFile(filepath.Join(dst, "database.json"))
	var d databaseDump
	if err != nil || json.Unmarshal(raw, &d) != nil {
		t.Fatal("dump")
	}
	for i, o := range d.Objects {
		if o.Kind == "sandbox" && o.ID == b.ID {
			b.TeardownReceipt = nil
			d.Objects[i].Data, _ = json.Marshal(b)
		}
	}
	raw, _ = dumpBytes(d)
	m.SHA256 = digestBytes(raw)
	manifest, _ := json.Marshal(m)
	for file, data := range map[string][]byte{"database.json": raw, "manifest.json": manifest} {
		if err = os.WriteFile(filepath.Join(dst, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad")
	if _, err = RestoreDatabaseToSQLite(dst, bad); err == nil || !strings.Contains(err.Error(), "receipt_invalid") {
		t.Fatal(err)
	}
	if _, err = os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("blocked restore created destination")
	}
}

func TestRollbackDoesNotRepairMissingState(t *testing.T) {
	f := newFixture(t, "viewer")
	db := f.s.store.db
	if _, err := db.Exec("DELETE FROM settings WHERE key='policy_revision'"); err != nil {
		t.Fatal(err)
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"freeze", "preflight", "verify", "resume"} {
		expectReason(t, *RollbackDatabase(f.cfg.StateDir, "", action, ""), "state_unreadable")
	}
	dest := filepath.Join(t.TempDir(), "denied")
	if _, err := ExportDatabase(f.cfg.StateDir, "", dest); err == nil {
		t.Fatal("export repaired state")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestRollbackUnreadableDB(t *testing.T) {
	f := newFixture(t, "viewer")
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	r := rollbackCheck(f.s.store.db, time.Now, "preflight", "", protocol.RollbackRequest{})
	expectReason(t, *r, "state_unreadable")
}
