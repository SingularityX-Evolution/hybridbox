package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestWorkspaceCreation(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{MaxActiveVCPU: 3})
	sign := tenantIssuer(t, f)
	token := sign("user", "", false)
	info := func() protocol.IdentityInfo {
		return tenantJSON[protocol.IdentityInfo](t, tenantCall(t, f, token, "", "GET", "/v1/identity", nil, 200))
	}
	personal := info()
	if personal.CanCreateTeam || len(personal.Workspaces) != 1 || !personal.Workspaces[0].Personal {
		t.Fatal(personal)
	}
	call := func(body any, want int) []byte {
		return tenantCall(t, f, token, personal.Project, "POST", "/v1/workspaces", body, want)
	}
	req := map[string]string{"slug": "infra", "name": " \nIn\u202e\x00f\u200bra "}
	call(req, 403)
	tenantCall(t, f, token, personal.Project, "POST", "/v1/orgs", map[string]string{"slug": "infra"}, 403)
	tenantCall(t, f, token, personal.Project, "POST", "/v1/projects", map[string]string{"slug": "infra"}, 403)
	tenantCall(t, f, sign("alice", "", false), "poc", "POST", "/v1/workspaces", map[string]string{"slug": "first"}, 201)
	f.cfg.MaxOrgsPerUser = 1
	restartTenant(t, f)
	token = tenantIssuer(t, f)("user", "", false)
	if !info().CanCreateTeam {
		t.Fatal("personal workspace counted as team")
	}
	for _, bad := range []map[string]string{{"slug": "../poc"}, {"slug": "infra", "role": "owner"}, {"slug": "infra", "name": strings.Repeat("名", 81)}} {
		call(bad, 400)
	}
	call(map[string]string{"slug": "first"}, 409)
	space := tenantJSON[protocol.Workspace](t, call(req, 201))
	if space.Name != "Infra" || space.OrgName != space.Name || space.Slug != "infra" || space.Role != "owner" || space.Personal || !protocol.ValidID(space.OrgID) || !protocol.ValidID(space.ProjectID) {
		t.Fatal(space)
	}
	if next := info(); next.CanCreateTeam || len(next.Projects) != 2 || len(next.Workspaces) != 2 || next.Workspaces[1] != space {
		t.Fatal(next)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM quota_limits WHERE scope_id IN ($1,$2) AND max_active_vcpu=3", 2, space.OrgID, userQuotaID(space.ProjectID, "user"))
	tenantCount(t, f, "SELECT COUNT(*) FROM audit WHERE action='workspace.create' AND actor='user'", 1)
	if err := tenantJSON[protocol.APIError](t, call(map[string]string{"slug": "overflow"}, 429)); err.Code != "quota_exceeded" {
		t.Fatal(err)
	}
	tenantCall(t, f, token, space.ProjectID, "DELETE", "/v1/orgs/"+space.OrgID, nil, 200)
	if !info().CanCreateTeam {
		t.Fatal("disabled team still counted")
	}
	if second := tenantJSON[protocol.Workspace](t, call(map[string]string{"slug": "second"}, 201)); second.Name != "second" {
		t.Fatal(second)
	}
}

func TestProjectQuotaReportsSharedCeilingAndRawRow(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 1})
	org := protocol.QuotaSpec{MaxActiveSandboxes: 2, MaxActiveVCPU: 6, MaxDiskGiB: 20}
	project := protocol.QuotaSpec{MaxActiveVCPU: 12, MaxActiveMemoryMiB: 4096, MaxDiskGiB: 10}
	tenantCall(t, f, f.alice, "poc", "PUT", "/v1/quotas?scope_kind=org", org, 200)
	tenantCall(t, f, f.alice, "poc", "PUT", "/v1/quotas?scope_kind=project", project, 200)
	view := tenantJSON[struct {
		Quota  protocol.QuotaSpec `json:"quota"`
		Limits protocol.QuotaSpec `json:"limits"`
	}](t, tenantCall(t, f, f.bob, "poc", "GET", "/v1/quotas?scope_kind=project", nil, 200))
	want := protocol.QuotaSpec{MaxActiveSandboxes: 2, MaxActiveVCPU: 6, MaxActiveMemoryMiB: 4096, MaxDiskGiB: 10}
	if view.Quota != want || view.Limits != project {
		t.Fatalf("project view %+v", view)
	}
}

func TestMemberProfilesFromVerifiedClaims(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
	sign := tenantIssuer(t, f)
	token := sign("alice", " A\n\u202e\u200b"+strings.Repeat("名", 140), true)
	identity := func() { tenantCall(t, f, token, "poc", "GET", "/v1/identity", nil, 200) }
	identity()
	revision := func() string {
		t.Helper()
		query := "SELECT total_changes()"
		if f.s.store.db.cloud() {
			query = "SELECT xmin::text FROM objects WHERE kind='user-profile' AND id='alice'"
		}
		var rev string
		if err := f.s.store.db.QueryRow(query).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	before := revision()
	identity()
	if revision() != before {
		t.Fatal("unchanged claims rewrote profile")
	}
	for _, path := range []string{"/v1/members", "/v1/projects/poc/members"} {
		members := tenantJSON[[]protocol.Member](t, tenantCall(t, f, token, "poc", "GET", path, nil, 200))
		if len(members) != 2 || members[0].Email != "A"+strings.Repeat("名", 127) || members[1].Email != "" {
			t.Fatal(members)
		}
	}
	token = sign("alice", "alice@example.test", true)
	identity()
	profile, err := get[protocol.UserProfile](f.s.store.db, "user-profile", "alice")
	if err != nil || profile.Email != "alice@example.test" {
		t.Fatal(profile, err)
	}
	tenantCall(t, f, token, "poc", "PUT", "/v1/projects/poc/members", map[string]string{"subject": "bob", "name": "fake", "role": "owner"}, 400)
}

type issuedInvite struct {
	inviteInfo
	Token string `json:"token"`
}

func TestProjectInviteLifecycle(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 2})
	_, device := f.readyNode()
	p := addTenantProject(t, f, "team", true)
	path := "/v1/projects/" + p.ID + "/invites"
	sign := tenantIssuer(t, f)
	admin, bob, guest := sign("alice", "", false), sign("bob", "", false), sign("guest", "guest@example.test", true)
	create := func(req any) issuedInvite {
		return tenantJSON[issuedInvite](t, tenantCall(t, f, admin, p.ID, "POST", path, req, 201))
	}
	accept := func(user, token string, want int) map[string]any {
		return tenantJSON[map[string]any](t, tenantCall(t, f, user, "", "POST", "/v1/invites/accept", map[string]string{"token": token}, want))
	}
	list := func() []inviteInfo {
		body := tenantCall(t, f, admin, p.ID, "GET", path, nil, 200)
		if bytes.Contains(body, []byte("token")) {
			t.Fatal("token material disclosed")
		}
		return tenantJSON[[]inviteInfo](t, body)
	}
	for _, req := range []map[string]any{{"extra": true}, {"ttl_seconds": nil}, {"role": nil}, {"max_uses": nil}, {"role": "root"}, {"ttl_seconds": 299}, {"ttl_seconds": 604801}, {"max_uses": 0}, {"max_uses": 51}} {
		tenantCall(t, f, admin, p.ID, "POST", path, req, 400)
	}
	const rootInvites = "/v1/projects/poc/invites"
	tenantCall(t, f, admin, "", "POST", rootInvites, map[string]any{}, 403)
	tenantCall(t, f, admin, "", "GET", rootInvites, nil, 403)
	tenantCall(t, f, admin, "", "DELETE", rootInvites+"/invite-example", nil, 403)
	tenantCall(t, f, admin, "poc", "POST", path, map[string]any{}, 403)
	tenantCall(t, f, bob, "poc", "GET", "/v1/projects/poc/invites", nil, 403)
	tenantCall(t, f, guest, "", "GET", "/v1/identity", nil, 403)
	accept(guest, "invalid", 400)
	inv := create(map[string]any{"role": "viewer"})
	if inv.Role != "viewer" || inv.MaxUses != 5 || inv.ExpiresAt.Sub(inv.CreatedAt) != 24*time.Hour || len(inv.Token) != 43 || len(list()) != 1 {
		t.Fatal("incorrect invite defaults")
	}
	var raw []byte
	if err := f.s.store.db.QueryRow("SELECT data FROM objects WHERE kind='project-invite' AND id=$1", hash(inv.Token)).Scan(&raw); err != nil || bytes.Contains(raw, []byte(inv.Token)) || !bytes.Contains(raw, []byte(hash(inv.Token))) {
		t.Fatal("invalid invite storage", err)
	}
	if status, _ := f.request(device, "", "POST", "/v1/invites/accept", "", map[string]string{"token": inv.Token}); status != 403 {
		t.Fatal("device accepted invitation", status)
	}
	tenantCall(t, f, "", "", "POST", "/v1/invites/accept", map[string]string{"token": inv.Token}, 401)
	tenantCall(t, f, guest, "", "POST", "/v1/invites/accept", map[string]string{"token": inv.Token, "role": "owner"}, 400)
	if out := accept(admin, inv.Token, 200); out["already_member"] != true || out["role"] != "owner" || list()[0].Uses != 0 {
		t.Fatal(out)
	}
	if out := accept(guest, inv.Token, 200); out["already_member"] != false || out["role"] != "viewer" || out["project_id"] != p.ID {
		t.Fatal(out)
	}
	accept(guest, inv.Token, 200)
	if list()[0].Uses != 1 {
		t.Fatal("repeat consumed use")
	}
	tenantCall(t, f, guest, p.ID, "GET", path, nil, 403)
	memberPath := "/v1/projects/" + p.ID + "/members/guest"
	m := tenantJSON[protocol.ProjectMember](t, tenantCall(t, f, admin, p.ID, "GET", memberPath, nil, 200))
	if m.Email != "guest@example.test" || m.AddedBy != "alice" {
		t.Fatal(m)
	}
	tenantCall(t, f, admin, p.ID, "DELETE", memberPath, nil, 200)
	fresh := create(map[string]any{})
	if out := accept(guest, fresh.Token, 200); out["already_member"] != false || out["role"] != "operator" {
		t.Fatal(out)
	}
	tenantCall(t, f, admin, "poc", "DELETE", "/v1/projects/poc/invites/"+inv.ID, nil, 404)
	tenantCall(t, f, admin, p.ID, "DELETE", path+"/"+inv.ID, nil, 200)
	accept(guest, inv.Token, 404)
	tenantCall(t, f, admin, "poc", "DELETE", "/v1/projects/poc/members/bob", nil, 200)
	accept(bob, fresh.Token, 403)
	for i := 1; i < 16; i++ {
		create(map[string]any{"ttl_seconds": 300})
	}
	tenantCall(t, f, admin, p.ID, "POST", path, map[string]any{}, 429)
	later := time.Now().Add(25 * time.Hour)
	f.s.now = func() time.Time { return later }
	if len(list()) != 0 {
		t.Fatal("expired invitations listed")
	}
	accept(guest, fresh.Token, 404)
	last := create(map[string]any{})
	tenantCount(t, f, "SELECT COUNT(*) FROM objects WHERE kind='project-invite'", 1)
	tenantCall(t, f, admin, p.ID, "DELETE", "/v1/projects/"+p.ID, nil, 200)
	accept(guest, last.Token, 404)
	tenantCount(t, f, "SELECT COUNT(*) FROM audit WHERE action='invite.accept'", 2)
	tenantCount(t, f, "SELECT COUNT(*) FROM audit WHERE action='invite.revoke'", 1)
}

func TestInviteLastUseIsAtomic(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxDiskGiB: 2})
	path := "/v1/projects/poc/invites"
	inv := tenantJSON[issuedInvite](t, tenantCall(t, f, f.alice, "poc", "POST", path, map[string]any{"max_uses": 1}, 201))
	body, _ := json.Marshal(map[string]string{"token": inv.Token})
	sign := tenantIssuer(t, f)
	start := make(chan struct{})
	const n = 8
	status := make(chan int, n)
	for i := 0; i < n; i++ {
		user := sign(fmt.Sprintf("guest-%d", i), "", false)
		go func() {
			<-start
			r := httptest.NewRequest("POST", "/v1/invites/accept", bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+user)
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			status <- w.Code
		}()
	}
	close(start)
	counts := map[int]int{}
	for range n {
		counts[<-status]++
	}
	if counts[200] != 1 || counts[404] != n-1 {
		t.Fatal(counts)
	}
	tenantCount(t, f, "SELECT COUNT(*) FROM memberships WHERE project_id='poc' AND role='operator' AND subject LIKE 'guest-%'", 1)
}
