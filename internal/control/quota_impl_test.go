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
	decode[protocol.ReportReceipt](t, status, b, 200)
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

func TestTenantTransientAbsentPreservesPendingReservationAgainstDoubleSpend(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	// Enforce a strict 2 vCPU org ceiling across two sibling projects so a
	// transient absent observation during startup can never allow double-spend
	// by either the same user or another project in the same organization.
	sibling := addTenantProject(t, f, "sibling", false)
	tenantCall(t, f, f.alice, "poc", "PUT", "/v1/quotas?scope_kind=org", protocol.QuotaSpec{MaxActiveVCPU: 2}, 200)
	tenantCall(t, f, f.alice, sibling.ID, "PUT", "/v1/projects/"+sibling.ID+"/members", protocol.Member{Subject: "bob", Role: "operator"}, 200)
	n, device := f.readyNode()
	tokSib := tenantJSON[map[string]any](t, tenantCall(t, f, f.alice, sibling.ID, "POST", "/v1/enrollments", map[string]any{"ttl_seconds": 60}, 201))["token"].(string)
	nSib, deviceSib, _ := f.enroll(tokSib)
	status, body := f.request(deviceSib, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
	})
	decode[protocol.ReportReceipt](t, status, body, 200)

	send := func(report protocol.Report) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
		decode[protocol.ReportReceipt](t, status, body, 200)
	}
	view := func(token, project, kind string) protocol.QuotaUsage {
		t.Helper()
		return tenantJSON[tenantQuotaView](t, tenantCall(t, f, token, project, "GET", "/v1/quotas?scope_kind="+kind, nil, 200)).Usage
	}

	opA := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "poc", "POST", "/v1/sandboxes", spec(n.ID, "vm-a"), 202))
	if u := view(f.alice, "poc", "org"); u.ReservedSandboxes != 1 || u.ReservedVCPU != 2 || u.ActiveSandboxes != 0 {
		t.Fatalf("expected 1 reserved 2 vCPU right after create, got %+v", u)
	}

	// Report #1: create transitions to unknown with absent runtime (must retain reservation).
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: opA.ID, State: "unknown",
		Runtime: protocol.RuntimeState{ID: opA.SandboxID, State: "absent"},
	}}})
	if u := view(f.alice, "poc", "org"); u.ReservedSandboxes != 1 || u.ReservedVCPU != 2 || u.ActiveSandboxes != 0 {
		t.Fatalf("unknown result released pending reservation prematurely: %+v", u)
	}

	// Report #2 & #3: standalone absent and stopped observations at the same
	// generation/revision while opA is unknown must keep the reservation intact.
	for _, obsState := range []string{"absent", "stopped"} {
		send(protocol.Report{Observations: []protocol.Observation{{
			SandboxID: opA.SandboxID, Generation: 1, Revision: opA.ExpectedRevision,
			Runtime: protocol.RuntimeState{ID: opA.SandboxID, State: obsState},
		}}})
		if u := view(f.alice, "poc", "org"); u.ReservedSandboxes != 1 || u.ReservedVCPU != 2 || u.ActiveSandboxes != 0 {
			t.Fatalf("transient %s observation during unknown startup released pending reservation: %+v", obsState, u)
		}
	}

	// Both same-user create in the same project and cross-project create in the
	// same org must be rejected with 409 quota_exceeded.
	deniedSame := tenantJSON[protocol.APIError](t, tenantCall(t, f, f.bob, "poc", "POST", "/v1/sandboxes", spec(n.ID, "vm-b-same"), 409))
	if deniedSame.Code != "quota_exceeded" {
		t.Fatalf("expected quota_exceeded in same project, got %+v", deniedSame)
	}
	deniedSibling := tenantJSON[protocol.APIError](t, tenantCall(t, f, f.bob, sibling.ID, "POST", "/v1/sandboxes", spec(nSib.ID, "vm-b-sib"), 409))
	if deniedSibling.Code != "quota_exceeded" {
		t.Fatalf("expected quota_exceeded in sibling project, got %+v", deniedSibling)
	}

	// Once A finishes starting and reports running, reserved transitions to active.
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: opA.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: opA.SandboxID, State: "running", BootID: "boot-1", Ready: true},
	}}})
	if u := view(f.bob, "poc", "project"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 || u.ReservedSandboxes != 0 || u.ReservedVCPU != 0 {
		t.Fatalf("project usage did not transition to active on running result: %+v", u)
	}
	if u := view(f.bob, "poc", "user"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 {
		t.Fatalf("user usage did not transition to active on running result: %+v", u)
	}

	// If a running desired-running sandbox had its reservation prematurely
	// released prior to control restart, startup reconciles it back to active.
	if err := f.s.tx(func(tx *storeTx) error { return f.s.tenant.ReleaseQuota(tx, opA.SandboxID, "stale") }); err != nil {
		t.Fatal(err)
	}
	if u := view(f.bob, "poc", "project"); u.ActiveSandboxes != 0 {
		t.Fatalf("expected 0 before restart, got %+v", u)
	}
	restartTenant(t, f)
	if u := view(f.bob, "poc", "project"); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 || u.ActiveMemoryMiB != 2048 {
		t.Fatalf("project usage not reconciled on restart: %+v", u)
	}

	// Confirmed failure must release the reserved quota so another create can proceed.
	stopOp := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "poc", "POST", "/v1/sandboxes/"+opA.SandboxID+"/actions", protocol.ActionRequest{
		Action: "stop", ExpectedRevision: 1,
	}, 202))
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: stopOp.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: opA.SandboxID, State: "stopped"},
	}}})
	opFail := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "poc", "POST", "/v1/sandboxes", spec(n.ID, "vm-fail"), 202))
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: opFail.ID, State: "failed", Error: "boot failed",
		Runtime: protocol.RuntimeState{ID: opFail.SandboxID, State: "absent"},
	}}})
	if u := view(f.alice, "poc", "org"); u != (protocol.QuotaUsage{}) {
		t.Fatalf("failed create did not release reserved quota: %+v", u)
	}
	tenantCall(t, f, f.bob, sibling.ID, "POST", "/v1/sandboxes", spec(nSib.ID, "vm-after-fail"), 202)
}

func TestTenantRevokedNodeDoesNotResurrectQuotaAcrossRestarts(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	team := addTenantProject(t, f, "revoked-node-team", true)
	tok := tenantJSON[map[string]any](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/enrollments", map[string]any{"ttl_seconds": 60}, 201))["token"].(string)
	n, device, _ := f.enroll(tok)
	status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
	})
	decode[protocol.ReportReceipt](t, status, body, 200)

	op := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/sandboxes", spec(n.ID, "team-vm"), 202))
	status, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: op.ID, State: "succeeded",
			Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot-rev", Ready: true},
		}},
	})
	decode[protocol.ReportReceipt](t, status, body, 200)

	view := func() protocol.QuotaUsage {
		t.Helper()
		return tenantJSON[tenantQuotaView](t, tenantCall(t, f, f.alice, team.ID, "GET", "/v1/quotas?scope_kind=project", nil, 200)).Usage
	}
	if u := view(); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 {
		t.Fatalf("expected active 2 vCPU before node revocation, got %+v", u)
	}

	tenantCall(t, f, f.alice, team.ID, "POST", "/v1/revocations", map[string]string{"kind": "node", "id": n.ID}, 200)
	if u := view(); u != (protocol.QuotaUsage{}) {
		t.Fatalf("expected 0 usage after node revocation, got %+v", u)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1 AND state='released'", 1, op.SandboxID)

	// Two consecutive tenantDirectory restarts must never resurrect the released
	// reservation for a sandbox on a revoked node.
	for i := range 2 {
		restartTenant(t, f)
		if u := view(); u != (protocol.QuotaUsage{}) {
			t.Fatalf("restart %d resurrected quota for revoked node: %+v", i+1, u)
		}
		tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1 AND state='released'", 1, op.SandboxID)
	}
}

func TestTenantStoppedSameRevisionLateRunningObservationDoesNotResurrectQuota(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 8})
	team := addTenantProject(t, f, "stop-late-obs-team", true)
	tok := tenantJSON[map[string]any](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/enrollments", map[string]any{"ttl_seconds": 60}, 201))["token"].(string)
	n, device, _ := f.enroll(tok)
	send := func(report protocol.Report) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report)
		decode[protocol.ReportReceipt](t, status, body, 200)
	}
	send(protocol.Report{
		Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
	})
	op := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/sandboxes", spec(n.ID, "stop-vm"), 202))
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: op.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot-stop", Ready: true},
	}}})

	view := func() protocol.QuotaUsage {
		t.Helper()
		return tenantJSON[tenantQuotaView](t, tenantCall(t, f, f.alice, team.ID, "GET", "/v1/quotas?scope_kind=project", nil, 200)).Usage
	}
	if u := view(); u.ActiveSandboxes != 1 || u.ActiveVCPU != 2 {
		t.Fatalf("expected active 2 vCPU before stop, got %+v", u)
	}

	stopOp := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", protocol.ActionRequest{
		Action: "stop", ExpectedRevision: 1,
	}, 202))
	// Report #1 confirms stopped at revision R and releases quota.
	send(protocol.Report{Results: []protocol.OperationResult{{
		OperationID: stopOp.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "stopped"},
	}}})
	if u := view(); u != (protocol.QuotaUsage{}) {
		t.Fatalf("expected released quota after stop result, got %+v", u)
	}

	// Report #2 delivers an intervening unknown observation at revision R, and
	// Report #3 delivers a late running observation for the same generation,
	// revision R, and boot_id. Neither may regress observed or resurrect quota.
	send(protocol.Report{Observations: []protocol.Observation{{
		SandboxID: op.SandboxID, Generation: 1, Revision: stopOp.ExpectedRevision,
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "unknown"},
	}}})
	send(protocol.Report{Observations: []protocol.Observation{{
		SandboxID: op.SandboxID, Generation: 1, Revision: stopOp.ExpectedRevision,
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot-stop", Ready: true},
	}}})
	if u := view(); u != (protocol.QuotaUsage{}) {
		t.Fatalf("late running observation after unknown resurrected quota: %+v", u)
	}
	stored, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || stored.Observed != "stopped" || stored.Desired != "stopped" {
		t.Fatalf("expected sandbox to remain stopped after unknown+late running, got %+v err=%v", stored, err)
	}

	// Also verify startup seeding ignores a non-root sandbox with missing
	// reservation row when desired!=running (consistent with released rows).
	ghost := spec(n.ID, "ghost-stopped")
	ghost.ID, ghost.Project, ghost.OrgID, ghost.Owner = "sbx-ghost-stopped", team.ID, team.OrgID, "alice"
	ghost.Desired, ghost.Observed, ghost.Generation, ghost.Revision = "stopped", "running", 1, 2
	if err := put(f.s.store.db, "sandbox", ghost.ID, ghost); err != nil {
		t.Fatal(err)
	}
	restartTenant(t, f)
	if u := view(); u != (protocol.QuotaUsage{}) {
		t.Fatalf("restart resurrected quota for stopped/desired-stopped sandbox: %+v", u)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1", 0, ghost.ID)

	// Because observed remained stopped, a subsequent start at revision R succeeds.
	startOp := tenantJSON[protocol.Operation](t, tenantCall(t, f, f.alice, team.ID, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", protocol.ActionRequest{
		Action: "start", ExpectedRevision: stopOp.ExpectedRevision,
	}, 202))
	if startOp.ExpectedRevision != stopOp.ExpectedRevision+1 {
		t.Fatalf("unexpected restart revision: %+v", startOp)
	}
}

func TestTenantHeartbeatQuotaBatchQueryCount(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 500, MaxActiveMemoryMiB: 512 * 1024, MaxActiveSandboxes: 200, MaxDiskGiB: 1000})
	n, device := f.readyNode()

	const count = 100
	const historicalReleased = 250
	var obs []protocol.Observation
	now := f.s.now()
	if err := f.s.tx(func(tx *storeTx) error {
		for i := range historicalReleased {
			oldID := fmt.Sprintf("sbx-hist-%04d", i)
			if _, err := tx.Exec(
				"INSERT INTO quota_reservations(sandbox_id,org_id,project_id,owner_subject,state,vcpu,memory_mib,disk_gib,updated_at) VALUES($1,'poc','poc','alice','released',2,2048,4,$2)",
				oldID, now.UnixMilli(),
			); err != nil {
				return err
			}
		}
		for i := range count {
			b := spec(n.ID, fmt.Sprintf("hb-%d", i))
			b.ID = fmt.Sprintf("sbx-hb-%03d", i)
			b.Project, b.OrgID, b.Owner = "poc", "poc", "alice"
			b.Desired, b.Observed, b.Readiness = "running", "running", "ready"
			b.BootID = fmt.Sprintf("boot-%03d", i)
			b.Generation, b.Revision = 1, 1
			b.UpdatedAt = now
			if err := put(tx, "sandbox", b.ID, b); err != nil {
				return err
			}
			if _, err := tx.Exec(reserveSQL, b.ID, "poc", "poc", "alice", b.Resources.VCPU, b.Resources.MemoryMiB, b.Resources.DiskGiB, now.UnixMilli()); err != nil {
				return err
			}
			obs = append(obs, protocol.Observation{
				SandboxID: b.ID, Generation: 1, Revision: 1,
				Runtime: protocol.RuntimeState{ID: b.ID, State: "running", BootID: b.BootID, Ready: true},
			})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	dir, ok := f.s.tenant.(*tenantDirectory)
	if !ok {
		t.Fatalf("expected *tenantDirectory, got %T", f.s.tenant)
	}
	queries, rowsLoaded := 0, 0
	dir.quotaQueryHook = func() { queries++ }
	dir.quotaRowsHook = func(n int) { rowsLoaded += n }
	defer func() {
		dir.quotaQueryHook = nil
		dir.quotaRowsHook = nil
	}()

	// A 1-sandbox report must fetch only that 1 row, ignoring all 250 historical released rows.
	status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: obs[:1]})
	decode[protocol.ReportReceipt](t, status, body, 200)
	if queries != 2 || rowsLoaded != 1 {
		t.Fatalf("expected 2 queries and 1 row for 1-sandbox report (with %d historical rows), got queries=%d rows=%d", historicalReleased, queries, rowsLoaded)
	}

	// A 100-sandbox report must fetch only those 100 rows in 2 total quota queries.
	queries, rowsLoaded = 0, 0
	status, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: obs})
	decode[protocol.ReportReceipt](t, status, body, 200)
	if queries != 2 || rowsLoaded != count {
		t.Fatalf("expected 2 queries and %d rows for %d-sandbox report, got queries=%d rows=%d", count, count, queries, rowsLoaded)
	}
}
