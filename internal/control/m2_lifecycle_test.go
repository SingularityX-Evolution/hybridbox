package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type lifecycleSnapshots struct {
	unavailableSnapshots
	close func() error
}

func (s lifecycleSnapshots) Close() error { return s.close() }

type lifecyclePool struct {
	unavailableWarmPool
	close func() error
}

func (p lifecyclePool) Close() error { return p.close() }

func TestM2ManagerLifecycle(t *testing.T) {
	f := newFixture(t, "operator")
	cfg := f.cfg
	cfg.StateDir = t.TempDir()
	oldSnapshots, oldPool := newSnapshotManager, newWarmPoolTracker
	t.Cleanup(func() { newSnapshotManager, newWarmPoolTracker = oldSnapshots, oldPool })
	startErr := errors.New("service initialization failed")
	snapshotErr := errors.New("snapshot shutdown failed")
	poolErr := errors.New("pool shutdown failed")
	for _, stage := range []string{"snapshot", "pool", "success"} {
		t.Run(stage, func(t *testing.T) {
			var events []string
			var lifetime context.Context
			shutdown := func(ctx context.Context, s *Server, name string, failure error) func() error {
				return func() error {
					if !errors.Is(ctx.Err(), context.Canceled) {
						t.Error("worker context not cancelled")
					}
					if _, err := policyRevision(s.store.db); err != nil {
						t.Error("store closed before workers", err)
					}
					events = append(events, name)
					return failure
				}
			}
			newSnapshotManager = func(ctx context.Context, s *Server) (snapshotManager, error) {
				lifetime = ctx
				if stage == "snapshot" {
					return nil, startErr
				}
				return lifecycleSnapshots{close: shutdown(ctx, s, "snapshot", snapshotErr)}, nil
			}
			newWarmPoolTracker = func(ctx context.Context, s *Server) (warmPoolTracker, error) {
				if stage == "snapshot" {
					t.Fatal("pool started after failure")
				}
				if stage == "pool" {
					return nil, startErr
				}
				return lifecyclePool{close: shutdown(ctx, s, "pool", poolErr)}, nil
			}
			s, err := New(cfg)
			if stage != "success" {
				if s != nil || !errors.Is(err, startErr) || lifetime == nil || lifetime.Err() == nil {
					t.Fatal("startup did not fail closed", s, err)
				}
				if stage == "pool" && (!errors.Is(err, snapshotErr) || !slices.Equal(events, []string{"snapshot"})) {
					t.Fatal("partial initialization leaked", events, err)
				}
				return
			}
			if err != nil || lifetime.Err() != nil {
				t.Fatal("worker lifetime ended at startup", err)
			}
			for range 2 {
				err = s.Close()
				if !errors.Is(err, snapshotErr) || !errors.Is(err, poolErr) || !slices.Equal(events, []string{"snapshot", "pool"}) {
					t.Fatal("shutdown order or error mismatch", events, err)
				}
			}
		})
	}
}

type objectTransferFixture struct {
	unavailableSnapshots
	size int64
}

func (m objectTransferFixture) ServeObjectTransfer(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "PUT" || r.URL.Path != "/v1/snapshot-objects/chunk" || r.URL.Query().Get("signature") != "test" {
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil || n != m.size {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return true
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

func TestM2ObjectTransfer(t *testing.T) {
	f := newFixture(t, "operator")
	send := func(path string, size int) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", path, bytes.NewReader(make([]byte, size)))
		f.s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	const path = "/v1/snapshot-objects/chunk"
	f.s.snapshots = unavailableSnapshots{}
	if code := send(path, 0); code != 501 {
		t.Fatal(code)
	}
	const size = 2 << 20
	f.s.snapshots = objectTransferFixture{size: size}
	if code := send(path, 0); code != 403 {
		t.Fatal("object authorization bypassed", code)
	}
	if code := send("/v1/snapshot-objects-extra/chunk", 0); code != 401 {
		t.Fatal("unexpected object route", code)
	}
	f.s.mu.Lock()
	done := make(chan int, 1)
	go func() { done <- send(path+"?signature=test", size) }()
	select {
	case code := <-done:
		f.s.mu.Unlock()
		if code != 204 {
			t.Fatal("transfer blocked or truncated", code)
		}
	case <-time.After(3 * time.Second):
		f.s.mu.Unlock()
		<-done
		t.Fatal("transfer waited for the writer mutex")
	}
}

func createM2Clone(t *testing.T, f *fixture, node string) protocol.Operation {
	t.Helper()
	b := spec(node, "clone")
	b.FromSnapshotID = "snap-one"
	status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-key", b)
	return decode[protocol.Operation](t, status, raw, 202)
}

func TestM2UnconfirmedRestoreReports(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.snapshots = testSnapshotManager{}
	n, client := f.readyNode()
	op := createM2Clone(t, f, n.ID)
	db := f.s.store.db
	op.Action, op.State = "stop", "running"
	if err := put(db, "operation", op.ID, op); err != nil {
		t.Fatal(err)
	}
	rt := protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "original"}
	report := func(r protocol.Report, want int) {
		t.Helper()
		status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", r)
		if status != want {
			t.Fatal(status, string(raw))
		}
		if want == 409 && (!bytes.Contains(raw, []byte("state_conflict")) || !bytes.Contains(raw, []byte("unconfirmed restore cannot be ready"))) {
			t.Fatal(string(raw))
		}
	}
	result := protocol.OperationResult{OperationID: op.ID, State: "failed", Runtime: rt}
	report(protocol.Report{Results: []protocol.OperationResult{result}}, 409)
	if got, err := get[protocol.Operation](db, "operation", op.ID); err != nil || got.State != "running" {
		t.Fatal(got, err)
	}
	b, err := get[protocol.Sandbox](db, "sandbox", op.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	// A stale ready flag is not proof of a completed import.
	b.Readiness = "ready"
	if err := put(db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	obs := protocol.Observation{SandboxID: b.ID, Generation: b.Generation, Revision: b.Revision, Runtime: rt}
	report(protocol.Report{Observations: []protocol.Observation{obs}}, 200)
	if got, err := get[protocol.Sandbox](db, "sandbox", b.ID); err != nil || got.Readiness == "ready" || got.Reason != "SnapshotRestoreIncomplete" || got.BootID != rt.BootID {
		t.Fatal(got, err)
	}
	expiry := time.Now().Add(time.Minute)
	g := protocol.Grant{ID: "grant-old", TargetSandboxID: b.ID, ExpiresAt: expiry}
	if err := put(db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	cred := storedCredential{SandboxID: b.ID, Generation: b.Generation, Envelope: []byte("sealed")}
	cred.Serial, cred.ExpiresAt = "old", expiry
	if err := put(db, "workload-credential", cred.Serial, cred); err != nil {
		t.Fatal(err)
	}
	obs.Runtime.BootID = "unexpected"
	for range 2 {
		report(protocol.Report{Observations: []protocol.Observation{obs}}, 200)
	}
	if got, err := get[protocol.Sandbox](db, "sandbox", b.ID); err != nil || got.Readiness == "ready" || got.Reason != "UnexpectedGuestRestart" || got.BootID != rt.BootID {
		t.Fatal(got, err)
	}
	if got, err := get[storedCredential](db, "workload-credential", cred.Serial); err != nil || got.RevokedAt == nil || len(got.Envelope) != 0 {
		t.Fatal("credential still live", err)
	}
	if got, err := get[string](db, "revoked-grant", g.ID); err != nil || got != g.ID {
		t.Fatal(got, err)
	}
	tenantCount(t, f, "SELECT count(*) FROM audit WHERE action='sandbox.unexpected-restart' AND target=$1", 1, b.ID)
}

// Use a real transaction for both kinds of pins. A second cancellation
// fails because ReleaseRestore requires exactly one matching row.
func seedM2Operation(t *testing.T, f *fixture, op protocol.Operation) {
	t.Helper()
	if err := put(f.s.store.db, "operation", op.ID, op); err != nil {
		t.Fatal(err)
	}
	if op.Action == "snapshot-create" {
		if _, err := f.s.store.db.Exec("INSERT INTO snapshot_chunk_refs VALUES($1,$2)", "export", op.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func requireM2Operation(t *testing.T, f *fixture, op protocol.Operation, state, reason string) {
	t.Helper()
	got, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || got.State != state || got.Error != reason {
		t.Fatal(got, err)
	}
}

func TestM2TransferRevocation(t *testing.T) {
	for _, scenario := range []string{"share", "demotion"} {
		t.Run(scenario, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
			f.s.snapshots = testSnapshotManager{}
			b, client := sharingSandbox(t, f)
			setShare(t, f, b.ID, "manage")
			export := protocol.Operation{ID: "op-export", Project: b.Project, Actor: "bob", SandboxID: b.ID, NodeID: b.NodeID, ExpectedRevision: b.Revision, Action: "snapshot-create", State: "running"}
			seedM2Operation(t, f, export)
			ordinary := export
			ordinary.ID, ordinary.Action = "op-stop", "stop"
			seedM2Operation(t, f, ordinary)
			clone := createM2Clone(t, f, b.NodeID)
			clone.Actor, clone.State = "bob", "unknown"
			seedM2Operation(t, f, clone)
			tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 2)
			reason := "project role changed"
			if scenario == "share" {
				reason = "sandbox sharing permission changed"
				setShare(t, f, clone.SandboxID, "manage")
				for _, id := range []string{b.ID, clone.SandboxID} {
					tenantCall(t, f, f.alice, "poc", "POST", "/v1/sandboxes/"+id+"/shares/revoke", map[string]string{"subject": "bob"}, 200)
				}
			} else {
				tenantCall(t, f, f.alice, "poc", "PUT", "/v1/projects/poc/members", protocol.Member{Subject: "bob", Role: "viewer"}, 200)
			}
			requireM2Operation(t, f, export, "cancelled", reason)
			requireM2Operation(t, f, clone, "cancelled", reason)
			requireM2Operation(t, f, ordinary, "running", "")
			tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 0)
			late := protocol.OperationResult{OperationID: export.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}}
			status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{late}})
			decode[protocol.ReportReceipt](t, status, raw, 200)
			requireM2Operation(t, f, export, "cancelled", reason)
			tenantCount(t, f, "SELECT count(*) FROM objects WHERE kind='snapshot-result'", 0)
		})
	}
}

func TestM2NodeAndTenantRevocation(t *testing.T) {
	for _, scope := range []string{"node", "projects", "orgs"} {
		t.Run(scope, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
			f.s.snapshots = testSnapshotManager{}
			b, _ := sharingSandbox(t, f)
			clone := createM2Clone(t, f, b.NodeID)
			clone.State = "running"
			seedM2Operation(t, f, clone)
			export := protocol.Operation{ID: "op-export", Project: b.Project, Actor: b.Owner, SandboxID: b.ID, NodeID: b.NodeID, ExpectedRevision: b.Revision, Action: "snapshot-create", State: "running"}
			seedM2Operation(t, f, export)
			pending, unknown, finished, other := export, export, export, export
			pending.ID, pending.Action, pending.State = "op-pending", "start", "pending"
			unknown.ID, unknown.Action, unknown.State = "op-unknown", "stop", "unknown"
			finished.ID, finished.Action, finished.State = "op-finished", "start", "succeeded"
			other.ID, other.Action, other.Project, other.NodeID = "op-other", "stop", "another", "other-node"
			for _, op := range []protocol.Operation{pending, unknown, finished, other} {
				seedM2Operation(t, f, op)
			}
			tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 2)
			tenantCount(t, f, "SELECT count(*) FROM quota_reservations WHERE state='active'", 2)
			reason := "tenant disabled"
			if scope == "node" {
				reason = "node revoked"
				for range 2 {
					tenantCall(t, f, f.alice, "poc", "POST", "/v1/revocations", map[string]string{"kind": "node", "id": b.NodeID}, 200)
				}
			} else {
				tenantCall(t, f, f.alice, "poc", "DELETE", "/v1/"+scope+"/poc", nil, 200)
				if disabled, err := get[bool](f.s.store.db, "disabled-snapshot-project", "poc"); err != nil || !disabled {
					t.Fatal(err)
				}
			}
			for _, op := range []protocol.Operation{clone, export, pending, unknown} {
				requireM2Operation(t, f, op, "cancelled", reason)
			}
			requireM2Operation(t, f, finished, "succeeded", "")
			requireM2Operation(t, f, other, "running", "")
			tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 0)
			tenantCount(t, f, "SELECT count(*) FROM quota_reservations WHERE state='active'", 0)
		})
	}
}

func TestM2DemotionOnRevokedSandbox(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	f.s.snapshots = testSnapshotManager{}
	b, _ := sharingSandbox(t, f)
	b.AccessRevoked = true
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	op := protocol.Operation{ID: "op-export", Project: b.Project, Actor: b.Owner, SandboxID: b.ID, NodeID: b.NodeID, Action: "snapshot-create", State: "unknown"}
	seedM2Operation(t, f, op)
	member := protocol.ProjectMember{Subject: b.Owner, ProjectID: b.Project, OrgID: b.OrgID, Role: "operator"}
	if err := f.s.tx(func(tx *storeTx) error { return f.s.tenant.(*tenantDirectory).demoteMember(tx, member) }); err != nil {
		t.Fatal(err)
	}
	requireM2Operation(t, f, op, "cancelled", "project role changed")
	tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 0)
}

type failingCancellation struct{ testSnapshotManager }

func (m failingCancellation) CancelOperation(tx *storeTx, op protocol.Operation) error {
	if err := m.ReleaseRestore(tx, op); err != nil {
		return err
	}
	return errors.New("cancellation interrupted")
}

func TestM2RevocationRollback(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	f.s.snapshots = failingCancellation{}
	n, _ := f.readyNode()
	op := createM2Clone(t, f, n.ID)
	tenantCall(t, f, f.alice, "poc", "POST", "/v1/revocations", map[string]string{"kind": "node", "id": n.ID}, 500)
	requireM2Operation(t, f, op, "pending", "")
	if got, err := get[protocol.Node](f.s.store.db, "node", n.ID); err != nil || got.Revoked {
		t.Fatal("partial node revocation", err)
	}
	tenantCount(t, f, "SELECT count(*) FROM snapshot_chunk_refs", 1)
	tenantCount(t, f, "SELECT count(*) FROM quota_reservations WHERE state='active'", 1)
}
