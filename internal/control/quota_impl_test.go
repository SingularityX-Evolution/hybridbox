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

// This SQLite-only fixture bypasses Server.mu to exercise contention at
// the single-connection pool. It does not model cloud transactions: PostgreSQL
// pins one *sql.Conn and requires Server.mu around s.tx.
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

func TestTenantPersonalQuotaCannotEscalate(t *testing.T) {
	for _, mode := range []protocol.RegistrationMode{protocol.RegistrationOpen, protocol.RegistrationOIDCDomain} {
		t.Run(string(mode), func(t *testing.T) {
			defaults := protocol.QuotaSpec{MaxActiveVCPU: 4, MaxActiveMemoryMiB: 8192, MaxActiveSandboxes: 2, MaxDiskGiB: 16}
			f := tenantFixture(t, mode, defaults)
			team := addTenantProject(t, f, "outside", true)
			sign := tenantIssuer(t, f)
			admin := sign("alice", "", false)
			token := sign("signup", "new@example.org", true)
			info := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, token, "", "POST", "/v1/register", nil, 200))
			p := info.Project
			load := func() quotaLimits {
				t.Helper()
				v, err := readLimits(f.s.store.db, info.OrgID, p, "signup")
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			tenantCall(t, f, token, p, "PUT", "/v1/projects/"+p+"/members", protocol.Member{Subject: "guest", Role: "operator"}, 200)
			for _, scope := range []string{"user", "org", "project", "user&scope_id=guest"} {
				for _, limits := range []protocol.QuotaSpec{{MaxActiveVCPU: 999999}, {}, {MaxActiveVCPU: 1}} {
					tenantCall(t, f, token, p, "PUT", "/v1/quotas?scope_kind="+scope, limits, 403)
				}
			}
			if v := load(); len(v) != 2 || v["user"] != defaults || v["org"] != defaults {
				t.Fatal(v)
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_limits", 2)
			tenantCall(t, f, token, p, "POST", "/v1/orgs", map[string]string{"slug": "new-org"}, 403)
			tenantCall(t, f, token, p, "POST", "/v1/projects", map[string]string{"slug": "extra"}, 403)
			tenantCall(t, f, token, p, "PUT", "/v1/quotas?project_id="+team.ID+"&scope_kind=project", defaults, 403)
			// Administrative targeting never grants a membership, even to the
			// root owner. A normal project header must still fail.
			tenantCall(t, f, admin, p, "PUT", "/v1/quotas?scope_kind=project", defaults, 403)
			for _, kind := range []string{"org", "project", "user"} {
				path := "/v1/quotas?project_id=" + p + "&scope_kind=" + kind
				if kind == "user" {
					path += "&scope_id=signup"
				}
				tenantCall(t, f, admin, "poc", "PUT", path, protocol.QuotaSpec{MaxActiveVCPU: 10}, 200)
				if v := load()[kind]; v.MaxActiveVCPU != 10 {
					t.Fatal(kind, v)
				}
			}
			tenantCall(t, f, admin, p, "GET", "/v1/catalog", nil, 403)
			tenantCall(t, f, admin, team.ID, "PUT", "/v1/projects/"+team.ID+"/members", protocol.Member{Subject: "signup", Role: "owner"}, 200)
			tenantCall(t, f, token, p, "DELETE", "/v1/projects/"+p, nil, 200)
			tenantCall(t, f, token, team.ID, "POST", "/v1/projects", map[string]string{"org_id": info.OrgID, "slug": "replacement"}, 403)
			tenantCount(t, f, "SELECT COUNT(*) FROM projects WHERE org_id=$1", 1, info.OrgID)
			tenantCount(t, f, "SELECT COUNT(*) FROM organizations WHERE created_by='signup'", 1)
		})
	}
}

func TestTenantTeamOwnerQuotaReductionOnly(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 6, MaxDiskGiB: 32})
	team := addTenantProject(t, f, "team-limits", true)
	for sub, role := range map[string]string{"bob": "owner", "guest": "viewer"} {
		tenantCall(t, f, f.alice, team.ID, "PUT", "/v1/projects/"+team.ID+"/members", protocol.Member{Subject: sub, Role: role}, 200)
	}
	tenantCall(t, f, f.bob, team.ID, "POST", "/v1/orgs", map[string]string{"slug": "rogue"}, 403)
	for _, scope := range []string{"project", "org", "user"} {
		tenantCall(t, f, f.bob, team.ID, "PUT", "/v1/quotas?scope_kind="+scope, protocol.QuotaSpec{MaxActiveVCPU: 1}, 403)
	}
	tenantCall(t, f, f.alice, team.ID, "PUT", "/v1/quotas?scope_kind=project", protocol.QuotaSpec{MaxActiveSandboxes: 3}, 200)
	tenantCall(t, f, f.alice, team.ID, "PUT", "/v1/quotas?scope_kind=org", protocol.QuotaSpec{MaxActiveMemoryMiB: 4096}, 200)
	path := "/v1/quotas?scope_kind=user&scope_id=guest"
	putLimit := func(v protocol.QuotaSpec, status int) {
		t.Helper()
		tenantCall(t, f, f.bob, team.ID, "PUT", path, v, status)
	}
	for _, q := range []protocol.QuotaSpec{{MaxActiveVCPU: 7}, {MaxDiskGiB: 33}, {MaxActiveMemoryMiB: 4097}, {MaxActiveSandboxes: 4}} {
		putLimit(q, 403)
	}
	// Even when the admin gave an exception above the default, the
	// delegated project owner cannot grant another such exception.
	tenantCall(t, f, f.alice, team.ID, "PUT", path, protocol.QuotaSpec{MaxActiveVCPU: 10}, 200)
	putLimit(protocol.QuotaSpec{MaxActiveVCPU: 8}, 403)
	putLimit(protocol.QuotaSpec{MaxActiveVCPU: 4}, 200)
	putLimit(protocol.QuotaSpec{}, 403)
	putLimit(protocol.QuotaSpec{MaxActiveVCPU: 5}, 403)
	putLimit(protocol.QuotaSpec{MaxDiskGiB: 1}, 403)
	tight := protocol.QuotaSpec{MaxActiveVCPU: 2, MaxActiveMemoryMiB: 2048, MaxActiveSandboxes: 1, MaxDiskGiB: 8}
	putLimit(tight, 200)
	for _, q := range []protocol.QuotaSpec{
		{MaxActiveVCPU: 3, MaxActiveMemoryMiB: 2048, MaxActiveSandboxes: 1, MaxDiskGiB: 8},
		{MaxActiveVCPU: 1, MaxActiveMemoryMiB: 2048, MaxActiveSandboxes: 1, MaxDiskGiB: 0},
	} {
		putLimit(q, 403)
	}
	l, err := readLimits(f.s.store.db, team.OrgID, team.ID, "guest")
	if err != nil || l["user"] != tight {
		t.Fatal(l, err)
	}
	tenantCall(t, f, f.alice, "poc", "DELETE", "/v1/projects/poc", nil, 200)
	tenantCall(t, f, f.alice, team.ID, "PUT", "/v1/quotas?scope_kind=project", tight, 403)
	tenantCall(t, f, f.alice, team.ID, "POST", "/v1/orgs", map[string]string{"slug": "after-disable"}, 403)
}

func TestTenantUpgradePersonalCeilingsOnce(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{MaxActiveVCPU: 4, MaxDiskGiB: 8})
	sign := tenantIssuer(t, f)
	info := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, sign("member", "", false), "", "POST", "/v1/register", nil, 200))
	// Model the previous server, whose ordinary owners could change an
	// organization limit or leave it unset.
	if err := f.s.tx(func(tx *storeTx) error {
		if _, err := tx.Exec("DELETE FROM settings WHERE key='personal_quota_v1'"); err != nil {
			return err
		}
		return setQuota(tx, "org", info.OrgID, protocol.QuotaSpec{MaxActiveVCPU: 999999, MaxDiskGiB: 2})
	}); err != nil {
		t.Fatal(err)
	}
	restartTenant(t, f)
	l, err := readLimits(f.s.store.db, info.OrgID, info.Project, "member")
	if err != nil || l["org"] != (protocol.QuotaSpec{MaxActiveVCPU: 4, MaxDiskGiB: 2}) {
		t.Fatal(l, err)
	}
	tenantCall(t, f, f.alice, "poc", "PUT", "/v1/quotas?scope_kind=org&project_id="+info.Project, protocol.QuotaSpec{MaxActiveVCPU: 20}, 200)
	restartTenant(t, f)
	l, err = readLimits(f.s.store.db, info.OrgID, info.Project, "member")
	if err != nil || l["org"].MaxActiveVCPU != 20 {
		t.Fatal(l, err)
	}
}

func TestTenantQuotaRecoversAfterTransientAbsentObservationAndRestart(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	n, device := f.readyNode()
	op := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "", "POST", "/v1/sandboxes", spec(n.ID, "recover-vm"), 202))
	send := func(report protocol.Report) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
		decode[map[string]bool](t, status, body, 200)
	}
	// A transient absent observation during startup releases the reservation.
	send(protocol.Report{Observations: []protocol.Observation{{
		SandboxID: op.SandboxID, Generation: 1, Revision: op.ExpectedRevision,
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "absent"},
	}}})
	view := func(kind string) protocol.QuotaUsage {
		return tenantJSON[tenantQuotaView](t, tenantCall(t, f, f.bob, "", "GET", "/v1/quotas?scope_kind="+kind, nil, 200)).Usage
	}
	if u := view("project"); u.ActiveSandboxes != 0 || u.ReservedSandboxes != 0 {
		t.Fatalf("expected released reservation after absent observation, got %+v", u)
	}
	// Once the VM finishes starting and reports running, quota usage must reflect it again.
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: op.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot-1", Ready: true},
	}}})
	if u := view("project"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 || u.ActiveMemoryMiB != 2048 {
		t.Fatalf("project usage not restored on running result: %+v", u)
	}
	if u := view("user"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 {
		t.Fatalf("user usage not restored on running result: %+v", u)
	}
	// Even if a running sandbox had a released reservation prior to control restart, startup reconciles it.
	if err := f.s.tx(func(tx *storeTx) error { return f.s.tenant.ReleaseQuota(tx, op.SandboxID, "stale") }); err != nil {
		t.Fatal(err)
	}
	if u := view("project"); u.ActiveSandboxes != 0 {
		t.Fatalf("expected 0 before restart, got %+v", u)
	}
	restartTenant(t, f)
	if u := view("project"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 || u.ActiveMemoryMiB != 2048 {
		t.Fatalf("project usage not reconciled on restart: %+v", u)
	}
}
