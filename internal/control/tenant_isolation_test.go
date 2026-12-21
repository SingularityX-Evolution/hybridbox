package control

import (
	"bytes"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestTenantResourceIsolation(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	n, _ := f.readyNode()
	op := f.create(n, "hidden-sandbox", f.alice, "isolate-sandbox")
	db := f.s.store.db
	for kind, v := range map[string]any{
		"service": protocol.Service{ID: "hidden-service", SandboxID: op.SandboxID, Project: "poc", Owner: "alice"},
		"link":    protocol.Link{ID: "hidden-link", Project: "poc", Owner: "alice"},
		"storage": protocol.StorageProfile{ID: "hidden-storage", Project: "poc"},
		"grant":   protocol.Grant{ID: "hidden-grant", Project: "poc", Actor: "alice", ExpiresAt: time.Now().Add(time.Minute)},
	} {
		if err := put(db, kind, "hidden-"+kind, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		slug     string
		separate bool
	}{{"sibling", false}, {"other-org", true}} {
		t.Run(tc.slug, func(t *testing.T) {
			p := addTenantProject(t, f, tc.slug, tc.separate)
			for _, path := range []string{"/v1/identity", "/v1/quotas", "/v1/projects", "/v1/orgs", "/v1/register", "/v1/nodes"} {
				method := "GET"
				if path == "/v1/register" {
					method = "POST"
				}
				tenantCall(t, f, f.bob, p.ID, method, path, nil, 403)
			}
			// Alice owns both projects. Authority must still be bound to
			// the selected project on every detail, mutation and list route.
			call := func(method, path string, body any, status int) []byte {
				t.Helper()
				return tenantCall(t, f, f.alice, p.ID, method, path, body, status)
			}
			box := "/v1/sandboxes/" + op.SandboxID
			for _, path := range []string{"/v1/nodes/" + n.ID, "/v1/operations/" + op.ID, box + "/shares", box + "/access", box + "/processes", "/v1/projects/poc", "/v1/projects/poc/members", "/v1/quotas?scope_kind=project&scope_id=poc", "/v1/quotas?scope_kind=user&scope_id=bob"} {
				call("GET", path, nil, 404)
			}
			call("POST", box+"/actions", map[string]string{"action": "stop"}, 404)
			call("POST", box+"/shares", protocol.SandboxShare{Subject: "bob", Permission: "view"}, 404)
			call("POST", box+"/shares/revoke", map[string]string{"subject": "bob"}, 404)
			call("POST", "/v1/services", protocol.Service{SandboxID: op.SandboxID}, 403)
			call("POST", "/v1/links", protocol.Link{SourceSandboxID: op.SandboxID}, 403)
			call("PUT", "/v1/projects/poc/members", protocol.Member{Subject: "bob", Role: "owner"}, 404)
			call("PUT", "/v1/quotas", map[string]any{"scope_kind": "project", "scope_id": "poc", "max_active_vcpu": 1}, 404)
			call("POST", "/v1/storage-profiles", protocol.StorageProfile{ID: "hidden-storage", Name: "storage", MetaURL: "sqlite3:///workspace/meta.db"}, 404)
			if tc.separate {
				call("GET", "/v1/orgs/poc", nil, 404)
				call("PUT", "/v1/quotas?scope_kind=org&scope_id=poc", protocol.QuotaSpec{}, 404)
			}
			for _, tc := range []struct {
				kind, id string
				status   int
			}{{"node", n.ID, 404}, {"link", "hidden-link", 403}, {"grant", "hidden-grant", 403}, {"member", "bob", 404}} {
				call("POST", "/v1/revocations", map[string]string{"kind": tc.kind, "id": tc.id}, tc.status)
			}
			for _, path := range []string{"/v1/catalog", "/v1/nodes", "/v1/sandboxes", "/v1/operations", "/v1/services", "/v1/links", "/v1/storage-profiles", "/v1/members"} {
				data := call("GET", path, nil, 200)
				for _, hidden := range []string{"hidden-", n.ID, op.ID, op.SandboxID, "bob"} {
					if bytes.Contains(data, []byte(hidden)) {
						t.Fatalf("%s leaked %q: %s", path, hidden, data)
					}
				}
			}
			view := tenantJSON[tenantQuotaView](t, call("GET", "/v1/quotas", nil, 200))
			if view.Usage != (protocol.QuotaUsage{}) {
				t.Fatal(view)
			}
			if node, err := get[protocol.Node](db, "node", n.ID); err != nil || node.Revoked {
				t.Fatal(node, err)
			}
			if role, err := f.s.tenant.MemberRole(db, "poc", "bob"); err != nil || role != "operator" {
				t.Fatal(role, err)
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_limits", 0)
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active'", 1)
		})
	}
}
