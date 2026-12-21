package control

import (
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

// The directory deliberately over-reports visibility to exercise the
// request-level guard independently from the tenant implementation.
type twoProjects struct{ tenantAuthorizer }

func (t twoProjects) AuthorizeActor(q querier, _ *http.Request, a *actor, project string) error {
	if project == "" {
		project = "secondary"
	}
	a.project = project
	var err error
	a.role, err = t.MemberRole(q, project, a.subject)
	return err
}
func (twoProjects) MemberRole(_ querier, project, subject string) (string, error) {
	switch {
	case project == "secondary" && subject == "bob", project == "poc" && subject == "alice":
		return "owner", nil
	case project == "secondary" && subject == "alice":
		return "viewer", nil
	default:
		return "", nil
	}
}
func (twoProjects) ProjectActive(_ querier, project string) (bool, error) {
	return project == "secondary" || project == "poc", nil
}
func (twoProjects) VisibleProjectIDs(querier, actor) (map[string]bool, error) {
	return map[string]bool{"poc": true, "secondary": true, "": true}, nil
}
func (twoProjects) AllowsProject(querier, actor, string) (bool, error) { return true, nil }
func (twoProjects) RevokeMember(tx *storeTx, a actor, subject string) error {
	return put(tx, "test-revocation", a.project+"/"+subject, true)
}
func (twoProjects) HandleTenantRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	if r.URL.Path == "/v1/register" && a.subject != "" && a.role == "" && a.project == "" {
		w.WriteHeader(204)
		return true, nil
	}
	return false, nil
}

func TestM1ProjectIsolation(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	op := f.create(n, "home", f.alice, "create-home")
	db := f.s.store.db
	for kind, v := range map[string]any{
		"grant":   protocol.Grant{ID: "home", Project: "poc", Actor: "alice", ExpiresAt: f.s.now().Add(time.Minute)},
		"link":    protocol.Link{ID: "home", Project: "poc", Owner: "alice"},
		"sandbox": protocol.Sandbox{ID: "home", Owner: "alice"}, // Legacy default only.
	} {
		if err := put(db, kind, "home", v); err != nil {
			t.Fatal(err)
		}
	}
	header := func(token, project string, want int) {
		t.Helper()
		r, err := http.NewRequest("GET", f.http.URL+"/v1/identity", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-HBX-Project", project)
		resp, err := f.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("project %q: %d want %d", project, resp.StatusCode, want)
		}
	}
	header(f.bob, "ignored", 200)
	f.s.tenant = twoProjects{f.s.tenant}
	header(f.bob, "poc", 403)
	header(f.alice, "poc", 200)
	status, body := f.request(f.client, f.bob, "GET", "/v1/identity", "", nil)
	if identity := decode[protocol.IdentityInfo](t, status, body, 200); identity.Project != "secondary" || identity.Role != "owner" {
		t.Fatal(identity)
	}
	if status, _ := f.request(f.client, f.bob, "POST", "/v1/register", "", nil); status != 204 {
		t.Fatal(status)
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	catalog := decode[protocol.Catalog](t, status, body, 200)
	if len(catalog.Nodes)+len(catalog.Sandboxes)+len(catalog.Operations) != 0 {
		t.Fatal("foreign catalog data")
	}
	denied := func(method, path string, v any) {
		t.Helper()
		status, body := f.request(f.client, f.bob, method, path, "other-project", v)
		if status != 403 && status != 404 {
			t.Fatalf("%s %s = %d: %s", method, path, status, body)
		}
	}
	sandbox := "/v1/sandboxes/" + op.SandboxID
	for _, path := range []string{"/v1/nodes/" + n.ID, "/v1/operations/" + op.ID, sandbox + "/processes", sandbox + "/shares", "/v1/sandboxes/home/access"} {
		denied("GET", path, nil)
	}
	for _, path := range []string{sandbox + "/processes", sandbox + "/credentials"} {
		denied("POST", path, map[string]string{})
	}
	denied("POST", "/v1/connections", protocol.ConnectionRequest{SandboxID: op.SandboxID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
	denied("POST", "/v1/services", protocol.Service{SandboxID: op.SandboxID})
	denied("POST", "/v1/links", protocol.Link{SourceSandboxID: op.SandboxID})
	denied("POST", "/v1/enrollments", map[string]string{"project": "poc"})
	for kind, id := range map[string]string{"node": n.ID, "link": "home", "grant": "home"} {
		denied("POST", "/v1/revocations", map[string]string{"kind": kind, "id": id})
	}
	status, body = f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "alice"})
	decode[map[string]bool](t, status, body, 200)
	if v, err := get[bool](db, "test-revocation", "secondary/alice"); err != nil || !v {
		t.Fatal(v, err)
	}
	if v, err := get[protocol.Node](db, "node", n.ID); err != nil || v.Revoked {
		t.Fatal(v, err)
	}
	if v, err := get[protocol.Sandbox](db, "sandbox", op.SandboxID); err != nil || v.AccessRevoked {
		t.Fatal(v, err)
	}
	if v, err := get[protocol.Operation](db, "operation", op.ID); err != nil || v.State != "pending" {
		t.Fatal(v, err)
	}
	if v, err := get[protocol.Link](db, "link", "home"); err != nil || v.Revoked {
		t.Fatal(v, err)
	}
	if _, err := get[string](db, "revoked-grant", "home"); err == nil {
		t.Fatal("foreign grant revoked")
	}
	status, body = f.request(f.client, f.bob, "POST", "/v1/enrollments", "", map[string]string{})
	token := decode[map[string]any](t, status, body, 201)
	if token["project"] != "secondary" {
		t.Fatal(token["project"])
	}
	second, device, _ := f.enroll(token["token"].(string))
	if second.Project != "secondary" {
		t.Fatal(second.Project)
	}
	status, body = f.request(device, "", "GET", "/v1/nodes/self", "", nil)
	if v := decode[protocol.Node](t, status, body, 200); v.Project != "secondary" {
		t.Fatal(v)
	}
}
