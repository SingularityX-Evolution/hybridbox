package control

import (
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func addTenantProject(t *testing.T, f *fixture, slug string, newOrg bool) protocol.Project {
	t.Helper()
	org := "poc"
	if newOrg {
		o := tenantJSON[protocol.Organization](t, tenantCall(t, f, f.alice, "poc", "POST", "/v1/orgs", map[string]string{"slug": slug}, 201))
		if o.Personal || o.CreatedBy != "alice" || o.Slug != slug || o.ID == "" {
			t.Fatal(o)
		}
		org = o.ID
	}
	req := map[string]string{"org_id": org, "slug": slug}
	p := tenantJSON[protocol.Project](t, tenantCall(t, f, f.alice, "poc", "POST", "/v1/projects", req, 201))
	if p.OrgID != org || p.Slug != slug || p.CreatedBy != "alice" || p.ID == "" {
		t.Fatal(p)
	}
	return p
}

func TestTenantDirectoryMembershipAndRestart(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 4})
	p := addTenantProject(t, f, "engineering", true)
	tenantCall(t, f, f.alice, "", "POST", "/v1/orgs", map[string]string{"slug": "engineering"}, 409)
	tenantCall(t, f, f.alice, p.ID, "POST", "/v1/projects", map[string]string{"slug": "engineering"}, 409)
	tenantCall(t, f, f.alice, p.ID, "GET", "/v1/orgs/"+p.OrgID, nil, 200)
	tenantCall(t, f, f.alice, p.ID, "GET", "/v1/projects/"+p.ID, nil, 200)
	tenantCall(t, f, f.bob, "", "POST", "/v1/projects", map[string]string{"slug": "other"}, 403)
	path := "/v1/projects/" + p.ID + "/members"
	set := func(token, subject, role string, status int) {
		t.Helper()
		tenantCall(t, f, token, p.ID, "PUT", path, protocol.Member{Subject: subject, Role: role}, status)
	}
	set(f.alice, "alice", "viewer", 409)
	set(f.alice, "bob", "invalid", 400)
	set(f.alice, "bob", "viewer", 200)
	set(f.bob, "bob", "owner", 403)
	set(f.bob, "alice", "viewer", 403)
	view := tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, f.bob, p.ID, "GET", "/v1/identity", nil, 200))
	if len(view.Projects) != 2 || view.Project != p.ID || view.OrgID != p.OrgID || view.Role != "viewer" {
		t.Fatal(view)
	}
	set(f.alice, "bob", "operator", 200)
	members := tenantJSON[[]protocol.ProjectMember](t, tenantCall(t, f, f.alice, p.ID, "GET", path, nil, 200))
	if len(members) != 2 || members[1].Role != "operator" || members[1].AddedBy != "alice" {
		t.Fatal(members)
	}
	tenantCall(t, f, f.alice, "poc", "POST", "/v1/revocations", map[string]string{"kind": "member", "id": "bob"}, 200)
	f.cfg.DefaultQuota = protocol.QuotaSpec{}
	restartTenant(t, f)
	tenantCall(t, f, f.bob, "poc", "GET", "/v1/identity", nil, 403)
	view = tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, f.bob, "", "GET", "/v1/identity", nil, 200))
	if view.Project != p.ID || view.Role != "operator" || len(view.Projects) != 1 {
		t.Fatal(view)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM memberships", 4)
	tenantCall(t, f, f.alice, p.ID, "DELETE", path, map[string]string{"subject": "bob"}, 200)
	tenantCall(t, f, f.bob, "", "GET", "/v1/identity", nil, 403)
	set(f.alice, "bob", "owner", 200)
	set(f.alice, "alice", "operator", 200)
	set(f.bob, "bob", "operator", 409)
	tenantCall(t, f, f.bob, p.ID, "DELETE", "/v1/orgs/"+p.OrgID, nil, 403)
	tenantCall(t, f, f.bob, p.ID, "POST", "/v1/projects/"+p.ID+"/disable", nil, 200)
	tenantCall(t, f, f.alice, p.ID, "GET", "/v1/nodes", nil, 403)
	restartTenant(t, f)
	tenantCall(t, f, f.bob, p.ID, "GET", "/v1/identity", nil, 403)
	tenantCall(t, f, f.alice, "poc", "GET", "/v1/nodes", nil, 200)
}

func TestTenantConfigSyncAndRevokeCascade(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	n, _ := f.readyNode()
	op := f.create(n, "box", f.bob, "member-cascade")
	path := "/v1/projects/poc/members"
	tenantCall(t, f, f.alice, "", "DELETE", path+"/bob", nil, 200)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 0)
	got, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatal(got, err)
	}
	restartTenant(t, f)
	tenantCall(t, f, f.bob, "", "GET", "/v1/identity", nil, 403)
	tenantCall(t, f, f.alice, "", "PUT", path, protocol.Member{Subject: "bob", Role: "viewer"}, 200)
	f.cfg.Members["alice"] = "operator"
	restartTenant(t, f)
	for sub, role := range map[string]string{"alice": "operator", "bob": "viewer"} {
		got, err := f.s.tenant.MemberRole(f.s.store.db, "poc", sub)
		if err != nil || got != role {
			t.Fatal(sub, got, err)
		}
	}
}

func TestTenantListPendingOrganizations(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	org := tenantJSON[protocol.Organization](t, tenantCall(t, f, f.alice, "", "POST", "/v1/orgs", map[string]string{"slug": "first"}, 201))
	tenantCall(t, f, f.alice, "", "GET", "/v1/orgs/"+org.ID, nil, 200)
	tenantCall(t, f, f.bob, "", "GET", "/v1/orgs/"+org.ID, nil, 403)
	for token, want := range map[string]int{f.alice: 2, f.bob: 1} {
		items := tenantJSON[[]protocol.Organization](t, tenantCall(t, f, token, "", "GET", "/v1/orgs", nil, 200))
		if len(items) != want {
			t.Fatalf("got %v want %d", items, want)
		}
	}
	tenantCall(t, f, f.alice, "", "DELETE", "/v1/orgs/"+org.ID, nil, 200)
	tenantCall(t, f, f.alice, "", "GET", "/v1/orgs/"+org.ID, nil, 404)
	p := addTenantProject(t, f, "owned", false)
	list := tenantJSON[[]protocol.Project](t, tenantCall(t, f, f.alice, "", "GET", "/v1/projects", nil, 200))
	if len(list) != 2 {
		t.Fatal(list)
	}
	tenantCall(t, f, f.alice, p.ID, "GET", "/v1/projects/"+p.ID+"/members/alice", nil, 200)
	tenantCall(t, f, f.alice, p.ID, "GET", "/v1/projects/"+p.ID+"/members/bob", nil, 404)
}

func TestTenantUpgradeReconcilesLegacyReservations(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	op := f.create(n, "legacy", f.bob, "legacy-sandbox")
	f.cfg.DefaultQuota = protocol.QuotaSpec{MaxActiveVCPU: 2}
	restartTenant(t, f)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active' AND sandbox_id=$1", 1, op.SandboxID)
	tenantCall(t, f, f.bob, "", "POST", "/v1/sandboxes", spec(n.ID, "other"), 409)
	tenantCall(t, f, f.alice, "", "DELETE", "/v1/orgs/poc", nil, 200)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 0)
	status, _ := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	if status != 403 {
		t.Fatal(status)
	}
	restartTenant(t, f)
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 0)
	tenantCall(t, f, f.bob, "", "GET", "/v1/identity", nil, 403)
}

func TestTenantOrgAfterLastProjectDisabled(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	p := addTenantProject(t, f, "orphan", true)
	tenantCall(t, f, f.alice, p.ID, "DELETE", "/v1/projects/"+p.ID, nil, 200)
	orgPath := "/v1/orgs/" + p.OrgID
	tenantCall(t, f, f.alice, "poc", "GET", orgPath, nil, 200)
	tenantCall(t, f, f.bob, "poc", "GET", orgPath, nil, 403)
	orgs := tenantJSON[[]protocol.Organization](t, tenantCall(t, f, f.alice, "poc", "GET", "/v1/orgs", nil, 200))
	if len(orgs) != 2 || orgs[0].ID != p.OrgID && orgs[1].ID != p.OrgID {
		t.Fatal(orgs)
	}
	replacement := tenantJSON[protocol.Project](t, tenantCall(t, f, f.alice, "poc", "POST", "/v1/projects", map[string]string{"org_id": p.OrgID, "slug": "replacement"}, 201))
	if replacement.OrgID != p.OrgID || replacement.ID == p.ID {
		t.Fatal(replacement)
	}
	tenantCall(t, f, f.alice, replacement.ID, "DELETE", "/v1/projects/"+replacement.ID, nil, 200)
	tenantCall(t, f, f.alice, "poc", "DELETE", orgPath, nil, 200)
	tenantCall(t, f, f.alice, "poc", "GET", orgPath, nil, 404)
}
