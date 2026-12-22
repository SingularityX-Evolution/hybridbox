package control

import (
	"database/sql"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestM2UnavailableSnapshots(t *testing.T) {
	f := newFixture(t, "viewer")
	f.s.snapshots = unavailableSnapshots{}
	n, client := f.readyNode()
	for _, tc := range []struct{ verb, path string }{
		{"GET", "/v1/snapshots"}, {"GET", "/v1/snapshots/snap-one"}, {"DELETE", "/v1/snapshots/snap-one"}, {"POST", "/v1/sandboxes/box/snapshots"},
	} {
		if status, body := f.request(f.client, f.alice, tc.verb, tc.path, "", nil); status != 501 || !strings.Contains(string(body), "snapshots_unavailable") {
			t.Fatal(status, string(body))
		}
	}
	if status, _ := f.request(client, "", "GET", "/v1/snapshots", "", ""); status != 403 {
		t.Fatal(status)
	}
	if status, _ := f.request(f.client, f.bob, "GET", "/v1/nodes/"+n.ID+"/warm-pool", "", nil); status != 403 {
		t.Fatal(status)
	}
	b := spec(n.ID, "clone")
	b.FromSnapshotID = "snap-one"
	before, err := readDump(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-key", b); status != 400 || !strings.Contains(string(body), "snapshots_unavailable") {
		t.Fatal(status, string(body))
	}
	after, err := readDump(f.s.store.db)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("rejected restore wrote control state", err)
	}
}

// A transactional stand-in records operation IDs so rollbacks, cancellation
// and duplicate reports exercise the same storage boundary as a real manager.
type testSnapshotManager struct{ unavailableSnapshots }

func (testSnapshotManager) ReserveRestore(tx *storeTx, a actor, b protocol.Sandbox, op protocol.Operation) error {
	if a.project != b.Project || b.FromSnapshotID != "snap-one" {
		return errors.New("wrong restore scope")
	}
	_, err := tx.Exec("INSERT INTO snapshot_chunk_refs VALUES($1,$2)", b.FromSnapshotID, op.ID)
	return err
}
func (testSnapshotManager) ReleaseRestore(tx *storeTx, op protocol.Operation) error {
	res, err := tx.Exec("DELETE FROM snapshot_chunk_refs WHERE chunk_key=$1", op.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("missing restore reference")
	}
	return nil
}
func (m testSnapshotManager) CancelOperation(tx *storeTx, op protocol.Operation) error {
	return m.ReleaseRestore(tx, op)
}
func (testSnapshotManager) OnProjectDisabled(tx *storeTx, project string) error {
	return put(tx, "disabled-snapshot-project", project, true)
}
func (testSnapshotManager) Transfer(_ *storeTx, _ actor, b protocol.Sandbox, op protocol.Operation) (protocol.Snapshot, protocol.SnapshotTransferTicket, error) {
	s := protocol.Snapshot{SnapshotID: "snap-one", Project: b.Project, OrgID: b.OrgID, Owner: b.Owner, SourceSandboxID: "source", Format: protocol.SnapshotFormatFileTreeCDC, Arch: "amd64", State: protocol.SnapshotStateReady, ManifestSHA256: strings.Repeat("a", 64), WrappedDEK: "wrapped", Signature: "sig"}
	method := "GET"
	if op.Action == "snapshot-create" {
		s.State, s.SourceSandboxID, s.ManifestSHA256 = protocol.SnapshotStateCreating, b.ID, ""
		method = "PUT"
	}
	end := time.Now().Add(time.Minute)
	url := &protocol.SnapshotPresignedURL{URL: "https://example.test/manifest", Method: method, ExpiresAt: end}
	return s, protocol.SnapshotTransferTicket{SnapshotID: s.SnapshotID, ExpiresAt: end, WrappedDEK: s.WrappedDEK, ManifestSHA256: s.ManifestSHA256, ManifestURL: url}, nil
}
func (testSnapshotManager) OnSnapshotResult(tx *storeTx, _ protocol.Sandbox, op protocol.Operation, res protocol.OperationResult) error {
	return put(tx, "snapshot-result", op.ID, res.State)
}

func TestM2RestoreLifecycle(t *testing.T) {
	for _, final := range []string{"succeeded", "failed", "cancelled"} {
		t.Run(final, func(t *testing.T) {
			f := newFixture(t, "operator")
			f.s.snapshots = testSnapshotManager{}
			n, client := f.readyNode()
			b := spec(n.ID, "clone")
			b.FromSnapshotID = "snap-one"
			status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-key", b)
			op := decode[protocol.Operation](t, status, raw, 202)
			refs := func(want int) {
				t.Helper()
				var n int
				if err := f.s.store.db.QueryRow("SELECT count(*) FROM snapshot_chunk_refs WHERE chunk_key=$1", op.ID).Scan(&n); err != nil || n != want {
					t.Fatal(n, err)
				}
			}
			refs(1)
			if final == "cancelled" {
				box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
				if err != nil {
					t.Fatal(err)
				}
				box.AccessRevoked = true
				if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
					t.Fatal(err)
				}
			}
			status, raw = f.request(client, "", "GET", "/v1/nodes/self/commands", "", nil)
			d := decode[protocol.Desired](t, status, raw, 200)
			if final == "cancelled" {
				if len(d.Commands) != 0 {
					t.Fatal("cancelled command dispatched")
				}
				refs(0)
				return
			}
			if len(d.Commands) != 1 || d.Commands[0].SnapshotTicket == nil || d.Commands[0].Snapshot == nil || d.Commands[0].Snapshot.SnapshotID != b.FromSnapshotID {
				t.Fatal("missing snapshot transfer")
			}
			r := protocol.OperationResult{OperationID: op.ID, State: "unknown", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "unknown"}}
			report := func(want int) {
				t.Helper()
				if status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{r}}); status != want {
					t.Fatal(status, string(raw))
				}
			}
			report(200)
			obs := protocol.Observation{Revision: 1, Generation: 1, SandboxID: op.SandboxID, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot"}}
			if status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: []protocol.Observation{obs}}); status != 200 {
				t.Fatal(status, string(raw))
			}
			if box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID); err != nil || box.Readiness == "ready" {
				t.Fatal("unconfirmed restore became ready", err)
			}
			refs(1)
			r.State = final
			if final == "succeeded" {
				r.Runtime = protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot"}
				report(409)
				refs(1)
				r.Snapshot = &protocol.SnapshotOperationResult{SnapshotID: b.FromSnapshotID}
			}
			report(200)
			report(200)
			box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := restoreConfirmed(f.s.store.db, box); err != nil || ok != (final == "succeeded") {
				t.Fatal(ok, err)
			}
			refs(0)
		})
	}
}

func TestM2SnapshotSourceUnchanged(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.snapshots = testSnapshotManager{}
	n, client := f.readyNode()
	op := f.create(n, "source", f.alice, "source-key")
	db := f.s.store.db
	before, err := get[protocol.Sandbox](db, "sandbox", op.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	op.Action = "snapshot-create"
	if err := put(db, "operation", op.ID, op); err != nil {
		t.Fatal(err)
	}
	status, raw := f.request(client, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, raw, 200)
	if len(d.Commands) != 1 || d.Commands[0].SnapshotTicket == nil {
		t.Fatal("missing transfer")
	}
	r := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "stopped"}, Snapshot: &protocol.SnapshotOperationResult{SnapshotID: "snap-one"}}
	if status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{r}}); status != 400 {
		t.Fatal(status, string(raw))
	}
	if _, err := get[string](db, "snapshot-result", op.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("invalid result reached manager", err)
	}
	r.Snapshot.ManifestSHA256, r.Snapshot.PlainTreeSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	if status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{r}}); status != 200 {
		t.Fatal(status, string(raw))
	}
	if got, err := get[string](db, "snapshot-result", op.ID); err != nil || got != "succeeded" {
		t.Fatal(got, err)
	}
	if after, err := get[protocol.Sandbox](db, "sandbox", op.SandboxID); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal(after, err)
	}
	directory := tenantDirectory{s: f.s}
	if err := f.s.tx(func(tx *storeTx) error { return directory.closeDisabledReservations(tx, false, before.Project) }); err != nil {
		t.Fatal(err)
	}
	if ok, err := get[bool](db, "disabled-snapshot-project", before.Project); err != nil || !ok {
		t.Fatal(err)
	}
}

func TestM2StorageMetric(t *testing.T) {
	kind := protocol.MetricStorageMiBSeconds
	var totals metricTotals
	if !validMetricKind(kind) || maxAdjustmentAbsDelta(kind) <= 0 || totals.add(kind, math.MinInt64) != nil {
		t.Fatal("storage units rejected")
	}
	s := buildMeteringSummary("project", "project", time.Time{}, time.Time{}, totals)
	if s.StorageMiBSeconds != math.MinInt64 || !s.NegativeBalance || !errors.Is(totals.add(kind, -1), errMeteringOverflow) {
		t.Fatal(s)
	}
}

type deniedTransfer struct{ testSnapshotManager }

func (deniedTransfer) Transfer(tx *storeTx, _ actor, _ protocol.Sandbox, op protocol.Operation) (protocol.Snapshot, protocol.SnapshotTransferTicket, error) {
	err := put(tx, "partial-transfer", op.ID, true)
	if err == nil {
		err = fail(403, "forbidden", "denied")
	}
	return protocol.Snapshot{}, protocol.SnapshotTransferTicket{}, err
}

func TestM2TransferDenialDoesNotBlockNode(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.snapshots = deniedTransfer{}
	n, client := f.readyNode()
	b := spec(n.ID, "clone")
	b.FromSnapshotID = "snap-one"
	status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-key", b)
	op := decode[protocol.Operation](t, status, raw, 202)
	ordinary := f.create(n, "ordinary", f.alice, "ordinary-key")
	status, raw = f.request(client, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, raw, 200)
	if len(d.Commands) != 1 || d.Commands[0].Operation.ID != ordinary.ID {
		t.Fatal("ordinary dispatch changed")
	}
	db := f.s.store.db
	if v, err := get[protocol.Operation](db, "operation", op.ID); err != nil || v.State != "cancelled" {
		t.Fatal(v, err)
	}
	var nrows int
	for _, q := range []string{"SELECT COUNT(*) FROM snapshot_chunk_refs", "SELECT COUNT(*) FROM objects WHERE kind='partial-transfer'"} {
		if err := db.QueryRow(q).Scan(&nrows); err != nil || nrows != 0 {
			t.Fatal(nrows, err)
		}
	}
}

type testPoolTracker struct{ unavailableWarmPool }

func (testPoolTracker) OnNodeStatus(tx *storeTx, n protocol.Node) error {
	return put(tx, "pool-heartbeat", n.ID, n.Status.WarmPool)
}

func TestM2WarmPoolHeartbeat(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.warmPool = testPoolTracker{}
	n, client := f.readyNode()
	pool := &protocol.WarmPoolStatus{Buckets: []protocol.WarmPoolBucketStatus{{WarmPoolBucket: protocol.WarmPoolBucket{Environment: "env", VCPU: 2, MemoryMiB: 2048, DiskGiB: 4, Target: 1}, Ready: 1}}}
	r := protocol.Report{Status: &protocol.NodeStatus{Platform: "darwin", Arch: "arm64", Phase: "notready", Limits: protocol.DefaultNodeLimits(), WarmPool: pool, CoWMode: "copy"}}
	if status, raw := f.request(client, "", "POST", "/v1/nodes/self/reports", "", r); status != 200 {
		t.Fatal(status, string(raw))
	}
	got, err := get[protocol.WarmPoolStatus](f.s.store.db, "pool-heartbeat", n.ID)
	if err != nil || !reflect.DeepEqual(*pool, got) {
		t.Fatal(got, err)
	}
	saved, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	if err != nil || saved.Status.WarmPool == nil || publicNode(saved).Status.WarmPool != nil {
		t.Fatal("unexpected catalog visibility", err)
	}
	pool.Buckets[0].Ready = -1
	if status, _ := f.request(client, "", "POST", "/v1/nodes/self/reports", "", r); status != 400 {
		t.Fatal(status)
	}
}
