package control

import (
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type testQuota struct {
	tenantAuthorizer
	reject bool
}

func (q testQuota) ReserveQuota(tx *storeTx, a actor, b protocol.Sandbox) error {
	if _, err := tx.Exec("INSERT INTO quota_reservations VALUES($1,$2,$3,$4,'reserved',1,1,1,1)", b.ID, b.OrgID, b.Project, a.subject); err != nil {
		return err
	}
	if q.reject {
		return fail(409, "quota_exceeded", "quota exceeded")
	}
	return nil
}
func (testQuota) ReleaseQuota(tx *storeTx, id, reason string) error {
	_, err := tx.Exec("DELETE FROM quota_reservations WHERE sandbox_id=$1", id)
	return err
}

type testRecorder struct{ noopMetering }

func (testRecorder) OnSandboxWindowOpen(tx *storeTx, b protocol.Sandbox, now time.Time) error {
	_, err := tx.Exec("INSERT INTO metering_balances VALUES('sandbox',$1,'vcpu_seconds',0)", b.ID)
	return err
}
func (testRecorder) OnSandboxWindowTick(tx *storeTx, b protocol.Sandbox, now time.Time) error {
	_, err := tx.Exec("UPDATE metering_balances SET balance_units=balance_units+1 WHERE scope_id=$1", b.ID)
	return err
}
func (testRecorder) OnSandboxWindowClose(tx *storeTx, b protocol.Sandbox, reason string, now time.Time) error {
	_, err := tx.Exec("UPDATE metering_balances SET balance_units=balance_units+10 WHERE scope_id=$1", b.ID)
	return err
}
func (testRecorder) HandleMeteringRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	if !a.relayReporter {
		return true, fail(403, "forbidden", "relay required")
	}
	w.WriteHeader(204)
	return true, nil
}

func TestM1TransactionBoundaries(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	tenant := f.s.tenant
	f.s.tenant = testQuota{tenant, true}
	f.s.metering = testRecorder{}
	const key = "create-atomic"
	status, _ := f.request(f.client, f.bob, "POST", "/v1/sandboxes", key, spec(n.ID, "vm"))
	if status != 409 {
		t.Fatal(status)
	}
	count := func(table string, want int) {
		t.Helper()
		var got int
		if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&got); err != nil || got != want {
			t.Fatal(table, got, err)
		}
	}
	count("quota_reservations", 0)
	f.s.tenant = testQuota{tenant, false}
	op := f.create(n, "vm", f.bob, key)
	count("quota_reservations", 1)
	count("metering_balances", 0)
	runtime := protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot", Ready: true}
	send := func(report protocol.Report, want int) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
		if status != want {
			t.Fatalf("%d: %s", status, body)
		}
	}
	result := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: runtime}
	send(protocol.Report{Results: []protocol.OperationResult{result, {OperationID: "unknown"}}}, 403)
	count("metering_balances", 0)
	send(protocol.Report{Results: []protocol.OperationResult{result}}, 200)
	send(protocol.Report{Results: []protocol.OperationResult{result}}, 200)
	obs := protocol.Observation{SandboxID: op.SandboxID, Generation: 1, Revision: op.ExpectedRevision, Runtime: runtime}
	send(protocol.Report{Observations: []protocol.Observation{obs}}, 200)
	obs.Runtime.State, obs.Runtime.Ready = "stopped", false
	send(protocol.Report{Observations: []protocol.Observation{obs}}, 200)
	count("quota_reservations", 0)
	var units int
	if err := f.s.store.db.QueryRow("SELECT balance_units FROM metering_balances").Scan(&units); err != nil || units != 11 {
		t.Fatal(units, err)
	}
}

func TestM1ScopedRoutes(t *testing.T) {
	f := newFixture(t, "operator")
	if f.s.cfg.RegistrationMode != protocol.RegistrationClosed {
		t.Fatal("unexpected registration mode")
	}
	f.s.metering = testRecorder{}
	f.s.cfg.RelayReportSecret = "reporter"
	for token, want := range map[string]int{f.alice: 403, "reporter": 204, "": 403} {
		status, _ := f.request(f.client, token, "POST", "/v1/metering/relay-reports", "", nil)
		if status != want {
			t.Fatal(status)
		}
	}
	if status, _ := f.request(f.client, "reporter", "GET", "/v1/identity", "", nil); status != 401 {
		t.Fatal(status)
	}
	db := f.s.store.db
	for kind, obj := range map[string]any{
		"sandbox":   protocol.Sandbox{ID: "foreign", Project: "other", Owner: "alice"},
		"node":      protocol.Node{ID: "foreign", Project: "other"},
		"storage":   protocol.StorageProfile{ID: "foreign", Project: "other"},
		"operation": protocol.Operation{ID: "foreign", Project: "other", Actor: "alice"},
	} {
		if err := put(db, kind, "foreign", obj); err != nil {
			t.Fatal(err)
		}
	}
	status, body := f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	cat := decode[protocol.Catalog](t, status, body, 200)
	if len(cat.Nodes)+len(cat.Sandboxes)+len(cat.Storage)+len(cat.Operations) != 0 {
		t.Fatal("foreign inventory exposed")
	}
	for _, path := range []string{"/v1/nodes/foreign", "/v1/operations/foreign", "/v1/orgs", "/v1/egress", "/v1/relay-admin"} {
		if status, _ := f.request(f.client, f.alice, "GET", path, "", nil); status != 404 {
			t.Fatal(path, status)
		}
	}
}

func TestM1DeferredReservationAndRevocation(t *testing.T) {
	for _, mode := range []string{"denied", "member", "share"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			db := f.s.store.db
			b := spec(n.ID, "delegated")
			b.ID, b.Project, b.Owner, b.Desired, b.Observed, b.Generation, b.Revision = "delegated", "poc", "alice", "stopped", "stopped", 1, 1
			if err := put(db, "sandbox", b.ID, b); err != nil {
				t.Fatal(err)
			}
			if err := put(db, "sandbox-shares", b.ID, protocol.SandboxShares{Shares: []protocol.SandboxShare{{Subject: "bob", Permission: "manage"}}}); err != nil {
				t.Fatal(err)
			}
			op := queuedOperation{Operation: protocol.Operation{ID: "delegated-start", Actor: "bob", Project: b.Project, NodeID: n.ID, SandboxID: b.ID, ExpectedRevision: 2, Action: "start", State: "pending"}, Deferred: true}
			if err := put(db, "operation", op.ID, op); err != nil {
				t.Fatal(err)
			}
			f.s.tenant = testQuota{f.s.tenant, true}
			want := 0
			if mode != "denied" {
				// The owner already holds a reservation. A delegated request has none.
				if _, err := db.Exec("INSERT INTO quota_reservations VALUES($1,'','poc','alice','reserved',1,1,1,1)", b.ID); err != nil {
					t.Fatal(err)
				}
				want = 1
				path, req := "/v1/revocations", map[string]string{"kind": "member", "id": "bob"}
				if mode == "share" {
					path, req = "/v1/sandboxes/"+b.ID+"/shares/revoke", map[string]string{"subject": "bob"}
				}
				if status, body := f.request(f.client, f.alice, "POST", path, "", req); status != 200 {
					t.Fatalf("%d %s", status, body)
				}
			}
			status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
			if desired := decode[protocol.Desired](t, status, body, 200); len(desired.Commands) != 0 {
				t.Fatal(desired.Commands)
			}
			got, err := get[protocol.Operation](db, "operation", op.ID)
			if err != nil || got.State != "cancelled" || (mode == "denied" && got.Error != "quota exceeded") {
				t.Fatal(got, err)
			}
			if v, err := get[protocol.Sandbox](db, "sandbox", b.ID); err != nil || v.Revision != 1 || v.Desired != "stopped" {
				t.Fatal(v, err)
			}
			var count int
			if err := db.QueryRow("SELECT COUNT(*) FROM quota_reservations").Scan(&count); err != nil || count != want {
				t.Fatal(count, err)
			}
		})
	}
}

func TestM1FailedRunAndFirstReadyObservation(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	f.s.tenant = testQuota{f.s.tenant, false}
	f.s.metering = testRecorder{}
	failed := f.create(n, "failed", f.bob, "create-failed")
	pending := f.create(n, "pending", f.bob, "create-pending")
	db := f.s.store.db
	if _, err := db.Exec("INSERT INTO metering_balances VALUES('sandbox',$1,'vcpu_seconds',0)", failed.SandboxID); err != nil {
		t.Fatal(err)
	}
	send := func(r protocol.Report) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", r)
		if status != 200 {
			t.Fatalf("%d %s", status, body)
		}
	}
	send(protocol.Report{Results: []protocol.OperationResult{
		{OperationID: failed.ID, State: "failed", Runtime: protocol.RuntimeState{ID: failed.SandboxID, State: "unknown"}},
		{OperationID: pending.ID, State: "unknown", Runtime: protocol.RuntimeState{ID: pending.SandboxID, State: "unknown"}},
	}})
	var id string
	if err := db.QueryRow("SELECT sandbox_id FROM quota_reservations").Scan(&id); err != nil || id != pending.SandboxID {
		t.Fatal(id, err)
	}
	obs := protocol.Observation{SandboxID: pending.SandboxID, Generation: 1, Revision: pending.ExpectedRevision, Runtime: protocol.RuntimeState{ID: pending.SandboxID, State: "running", Ready: true, BootID: "boot"}}
	send(protocol.Report{Observations: []protocol.Observation{obs}})
	send(protocol.Report{Observations: []protocol.Observation{obs}})
	for sandbox, want := range map[string]int{failed.SandboxID: 10, pending.SandboxID: 1} {
		var units int
		if err := db.QueryRow("SELECT balance_units FROM metering_balances WHERE scope_id=$1", sandbox).Scan(&units); err != nil || units != want {
			t.Fatal(sandbox, units, err)
		}
	}
}
