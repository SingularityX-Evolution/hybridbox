package websso

import (
	"net/http/httptest"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestTenantSwitchRequiresConfirmedSession(t *testing.T) {
	old := TenantContext{Identity: Identity{Subject: "alice", Project: "a", Role: "owner"}, OrgID: "org-a"}
	info := protocol.IdentityInfo{Subject: "alice", Project: "b", Role: "viewer", OrgID: "org-b", Projects: []protocol.ProjectMember{
		{ProjectID: "a", OrgID: "org-a", Subject: "alice", Role: "owner"},
		{ProjectID: "b", OrgID: "org-b", Subject: "alice", Role: "viewer"},
	}}
	next, err := ResolveTenant(old, info, "b")
	if err != nil || next.Project != "b" || next.OrgID != "org-b" || next.Role != "viewer" {
		t.Fatal(next, err)
	}
	r := httptest.NewRequest("GET", "/v1/catalog", nil)
	if err := next.BindRequest(r); err != nil || r.Header.Get("X-HBX-Project") != "b" {
		t.Fatal(err)
	}
	if old.BindRequest(r) == nil {
		t.Fatal("conflicting header accepted")
	}
	r.Header.Add("X-HBX-Project", "b")
	if next.BindRequest(r) == nil {
		t.Fatal("duplicate header accepted")
	}
	if _, err := ResolveTenant(old, info, ""); err == nil {
		t.Fatal("implicit switch")
	}
	for _, mutate := range []func(*protocol.IdentityInfo){
		func(v *protocol.IdentityInfo) { v.Subject = "mallory" },
		func(v *protocol.IdentityInfo) { v.OrgID = "org-a" },
		func(v *protocol.IdentityInfo) { v.Role = "owner" },
		func(v *protocol.IdentityInfo) { v.Projects[0].OrgID = "org-b" },
		func(v *protocol.IdentityInfo) { v.Projects[1].Subject = "bob" },
		func(v *protocol.IdentityInfo) { v.Projects[1].Revoked = true },
		func(v *protocol.IdentityInfo) { v.Projects = append(v.Projects, v.Projects[1]) },
		func(v *protocol.IdentityInfo) { v.Projects = v.Projects[:1] },
		func(v *protocol.IdentityInfo) { v.Projects = nil; v.OrgID = "" },
	} {
		v := info
		v.Projects = append([]protocol.ProjectMember(nil), info.Projects...)
		mutate(&v)
		if _, err := ResolveTenant(old, v, "b"); err == nil {
			t.Fatal(v)
		}
	}
	legacy := protocol.IdentityInfo{Subject: "alice", Project: "a", Role: "viewer"}
	if _, err := ResolveTenant(TenantContext{Identity: Identity{Subject: "alice"}}, legacy, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTenant(old, legacy, ""); err == nil {
		t.Fatal("accepted downgrade")
	}
}
