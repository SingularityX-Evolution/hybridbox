package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type tenantQuotaView struct {
	Quota protocol.QuotaSpec  `json:"quota"`
	Usage protocol.QuotaUsage `json:"usage"`
}

func TestTenantConcurrentQuota(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 4})
	n, device := f.readyNode()
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 10)
	for i := range 10 {
		body, err := json.Marshal(spec(n.ID, fmt.Sprintf("worker-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/v1/sandboxes", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+f.bob)
		r.Header.Set("Idempotency-Key", fmt.Sprintf("quota-race-%d", i))
		go func() {
			<-start
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			results <- w
		}()
	}
	close(start)
	var admitted []protocol.Operation
	denied := 0
	for range 10 {
		w := <-results
		switch w.Code {
		case 202:
			admitted = append(admitted, tenantJSON[protocol.Operation](t, w.Body.Bytes()))
		case 409:
			if tenantJSON[protocol.APIError](t, w.Body.Bytes()).Code != "quota_exceeded" {
				t.Fatal(w.Body.String())
			}
			denied++
		default:
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if len(admitted) != 2 || denied != 8 {
		t.Fatalf("admitted %d denied %d", len(admitted), denied)
	}
	t.Logf("10 concurrent creates, 4 vCPU limit: %d admitted, %d quota_exceeded", len(admitted), denied)
	for _, stmt := range []string{"SELECT COUNT(*) FROM quota_reservations", "SELECT COUNT(*) FROM objects WHERE kind='sandbox'", "SELECT COUNT(*) FROM objects WHERE kind='operation'", "SELECT COUNT(*) FROM idempotency"} {
		tenantCount(t, f, stmt, 2)
	}
	view := func() protocol.QuotaUsage {
		return tenantJSON[tenantQuotaView](t, tenantCall(t, f, f.bob, "", "GET", "/v1/quotas", nil, 200)).Usage
	}
	if u := view(); u.ReservedVCPU != 4 || u.ReservedSandboxes != 2 || u.CommittedDiskGiB != 8 {
		t.Fatal(u)
	}
	var report protocol.Report
	for _, op := range admitted {
		report.Results = append(report.Results, protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot", Ready: true}})
	}
	status, b := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
	decode[map[string]bool](t, status, b, 200)
	if u := view(); u.ActiveVCPU != 4 || u.ActiveSandboxes != 2 || u.ReservedVCPU != 0 || u.ActiveMemoryMiB != 4096 {
		t.Fatal(u)
	}
	for i, op := range admitted {
		for range 2 {
			if err := f.s.tx(func(tx *storeTx) error { return f.s.tenant.ReleaseQuota(tx, op.SandboxID, "stopped") }); err != nil {
				t.Fatal(err)
			}
		}
		tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 1-i)
	}
	if u := view(); u != (protocol.QuotaUsage{}) {
		t.Fatal(u)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='released' AND vcpu>=0 AND memory_mib>=0 AND disk_gib>=0", 2)
}

func TestTenantQuotaScopesAndAtomicDenial(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	p := addTenantProject(t, f, "sibling", false)
	for _, q := range []protocol.QuotaSpec{{MaxActiveSandboxes: -1}, {MaxActiveVCPU: -1}, {MaxActiveMemoryMiB: -1}, {MaxDiskGiB: -1}} {
		tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas", q, 400)
	}
	tenantCall(t, f, f.bob, "", "PUT", "/v1/quotas", protocol.QuotaSpec{}, 403)
	for _, input := range []any{map[string]any{"max_active_vcpu": 1.5}, map[string]any{"max_active_vcpu": nil}, map[string]any{}, map[string]any{"max_active_vcpu": 2, "unknown": 9}} {
		tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas", input, 400)
	}
	tenantCall(t, f, f.bob, "", "GET", "/v1/quotas?scope_kind=user&scope_id=alice", nil, 403)
	tenantCall(t, f, f.alice, p.ID, "PUT", "/v1/quotas?scope_kind=org", protocol.QuotaSpec{}, 403)
	reserve := func(id, owner, project string, deny bool) {
		t.Helper()
		a := actor{subject: "alice", project: project, orgID: "poc", role: "owner"}
		b := spec("node", "sandbox")
		b.ID, b.Owner, b.Project, b.OrgID = id, owner, project, "poc"
		if err := f.s.tx(func(tx *storeTx) error {
			err := f.s.tenant.ReserveQuota(tx, a, b)
			if !deny {
				return err
			}
			var api *apiError
			if !errors.As(err, &api) || api.status != 409 || api.code != "quota_exceeded" {
				t.Fatalf("wrong denial %v", err)
			}
			// Intentionally commit the outer transaction just as a cancelled
			// deferred operation would. The denied reservation must not exist.
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	reserve("one", "alice", "poc", false)
	reserve("one", "alice", "poc", false)
	for _, q := range []protocol.QuotaSpec{{MaxActiveSandboxes: 1}, {MaxActiveVCPU: 3}, {MaxActiveMemoryMiB: 4095}, {MaxDiskGiB: 7}} {
		tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas", q, 200)
		reserve("two", "alice", "poc", true)
		tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 1)
	}
	tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas?scope_kind=project", protocol.QuotaSpec{MaxActiveVCPU: 2}, 200)
	reserve("two", "bob", "poc", true)
	tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas?scope_kind=org", protocol.QuotaSpec{MaxActiveVCPU: 3}, 200)
	reserve("three", "alice", p.ID, true)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 1)
	tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas?scope_kind=org", protocol.QuotaSpec{MaxActiveVCPU: 4}, 200)
	reserve("three", "alice", p.ID, false)
	u := tenantJSON[tenantQuotaView](t, tenantCall(t, f, f.alice, "", "GET", "/v1/quotas?scope_kind=org", nil, 200))
	if u.Usage.ReservedVCPU != 4 {
		t.Fatal(u)
	}
	if err := f.s.tx(func(tx *storeTx) error { return f.s.tenant.ReleaseQuota(tx, "one", "stopped") }); err != nil {
		t.Fatal(err)
	}
	reserve("one", "alice", "poc", false)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 2)
	tenantCall(t, f, f.alice, p.ID, "DELETE", "/v1/projects/"+p.ID, nil, 200)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active' AND project_id='poc'", 1)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='released' AND project_id=$1", 1, p.ID)
}

func TestTenantDeferredQuotaCancelsOnPoll(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	n, device := f.readyNode()
	tenantCall(t, f, f.alice, "", "PUT", "/v1/quotas", protocol.QuotaSpec{MaxActiveVCPU: 1}, 200)
	b := spec(n.ID, "delegated")
	b.ID, b.Project, b.Owner, b.Desired, b.Observed, b.Generation, b.Revision = "delegated", "poc", "alice", "stopped", "stopped", 1, 1
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "sandbox-shares", b.ID, protocol.SandboxShares{Shares: []protocol.SandboxShare{{Subject: "bob", Permission: "manage"}}}); err != nil {
		t.Fatal(err)
	}
	op := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "", "POST", "/v1/sandboxes/"+b.ID+"/actions", protocol.ActionRequest{Action: "start", ExpectedRevision: 1}, 202))
	for range 2 {
		status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
		if out := decode[protocol.Desired](t, status, body, 200); len(out.Commands) != 0 {
			t.Fatal(out)
		}
	}
	got, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || got.State != "cancelled" || got.Error != "quota exceeded" {
		t.Fatal(got, err)
	}
	stored, err := get[protocol.Sandbox](f.s.store.db, "sandbox", b.ID)
	if err != nil || stored.Revision != 1 || stored.Desired != "stopped" {
		t.Fatal(stored, err)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations", 0)
}

// Bypass the HTTP business mutex as well. The store's single writer must
// serialize even direct simultaneous transactions through the hook.
func TestTenantQuotaTransactionContention(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 4})
	start := make(chan struct{})
	results := make(chan error, 10)
	for i := range 10 {
		go func() {
			b := spec("node", "pending")
			b.ID, b.Owner, b.Project = fmt.Sprintf("sandbox-%d", i), "bob", "poc"
			<-start
			results <- f.s.tx(func(tx *storeTx) error {
				return f.s.tenant.ReserveQuota(tx, actor{subject: "bob", project: "poc", role: "operator"}, b)
			})
		}()
	}
	close(start)
	var admitted, denied int
	for range 10 {
		err := <-results
		var api *apiError
		switch {
		case err == nil:
			admitted++
		case errors.As(err, &api) && api.status == 409 && api.code == "quota_exceeded":
			denied++
		default:
			t.Fatal(err)
		}
	}
	if admitted != 2 || denied != 8 {
		t.Fatal(admitted, denied)
	}
	tenantCount(t, f, "SELECT SUM(vcpu) FROM quota_reservations WHERE state='active'", 4)
}
