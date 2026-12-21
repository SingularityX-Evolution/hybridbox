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
