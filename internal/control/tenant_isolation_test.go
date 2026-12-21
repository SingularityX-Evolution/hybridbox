package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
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

func tenantGrant(t *testing.T, f *fixture, token, project, sandbox string) protocol.Grant {
	t.Helper()
	req := protocol.ConnectionRequest{SandboxID: sandbox, Action: "exec", SourcePeerKey: key.NewNode().Public().String()}
	conn := tenantJSON[protocol.Connection](t, tenantCall(t, f, token, project, "POST", "/v1/connections", req, 201))
	g, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, f.s.now())
	if err != nil || g.Project != project || g.TargetSandboxID != sandbox {
		t.Fatal(g, err)
	}
	return g
}

func TestTenantDemotionRevokesBeforePoll(t *testing.T) {
	for _, tc := range []struct{ old, new string }{{"owner", "operator"}, {"operator", "viewer"}, {"owner", "viewer"}} {
		t.Run(tc.old+"-to-"+tc.new, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
			db := f.s.store.db
			b, device := sharingSandbox(t, f)
			team := addTenantProject(t, f, "unaffected", true)
			set := func(role string) {
				t.Helper()
				tenantCall(t, f, f.alice, "poc", "PUT", "/v1/projects/poc/members", protocol.Member{Subject: "bob", Role: role}, 200)
			}
			if tc.old == "operator" {
				setShare(t, f, b.ID, "use")
			} else {
				set(tc.old)
			}
			g := tenantGrant(t, f, f.bob, "poc", b.ID)
			otherActor := tenantGrant(t, f, f.alice, "poc", b.ID)
			for _, other := range []protocol.Grant{
				{ID: "expired", Actor: "bob", Project: "poc", ExpiresAt: f.s.now().Add(-time.Second)},
				{ID: "foreign", Actor: "bob", Project: team.ID, ExpiresAt: f.s.now().Add(time.Minute)},
			} {
				if err := put(db, "grant", other.ID, other); err != nil {
					t.Fatal(err)
				}
			}
			foreign := protocol.Operation{ID: "team-op", Actor: "bob", Project: team.ID, State: "pending", Action: "create", SandboxID: "team-sandbox"}
			if err := put(db, "operation", foreign.ID, foreign); err != nil {
				t.Fatal(err)
			}
			own := f.create(protocol.Node{ID: b.NodeID}, "owned", f.bob, "pending-owned")
			lost := own
			if tc.old == "owner" {
				// A project owner may start another user's stopped sandbox.
				// An operator without a manage share cannot.
				target := spec(b.NodeID, "another")
				target.ID, target.Owner, target.Project, target.OrgID = "another", "alice", "poc", "poc"
				target.Generation, target.Revision, target.Desired, target.Observed = 1, 1, "stopped", "stopped"
				if err := put(db, "sandbox", target.ID, target); err != nil {
					t.Fatal(err)
				}
				lost = tenantJSON[protocol.Operation](t, tenantCall(t, f, f.bob, "poc", "POST", "/v1/sandboxes/another/actions", protocol.ActionRequest{Action: "start", ExpectedRevision: 1}, 202))
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1 AND state='active'", 1, lost.SandboxID)
			tenantCount(t, f, "SELECT COUNT(*) FROM objects WHERE kind='revoked-grant'", 0)
			set(tc.new)
			// Inspect persisted state before the first poll, including
			// preserved authority for the operator's own pending create.
			tenantCount(t, f, "SELECT COUNT(*) FROM objects WHERE kind='revoked-grant'", 1)
			tenantCount(t, f, "SELECT COUNT(*) FROM objects WHERE kind='revoked-grant' AND id=$1", 1, g.ID)
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1 AND state='released'", 1, lost.SandboxID)
			expected := map[string]string{foreign.ID: "pending", lost.ID: "cancelled", own.ID: "cancelled"}
			if tc.new == "operator" {
				expected[own.ID] = "pending"
				tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id=$1 AND state='active'", 1, own.SandboxID)
			}
			for id, state := range expected {
				op, err := get[protocol.Operation](db, "operation", id)
				if err != nil || op.State != state {
					t.Fatal(op, err)
				}
			}
			status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
			desired := decode[protocol.Desired](t, status, body, 200)
			if !slices.Contains(desired.RevokedGrants, g.ID) || slices.Contains(desired.RevokedGrants, otherActor.ID) || slices.Contains(desired.RevokedGrants, "foreign") {
				t.Fatal(desired.RevokedGrants)
			}
			for _, cmd := range desired.Commands {
				if cmd.Operation.ID == lost.ID {
					t.Fatal("dispatched cancelled operation")
				}
			}
			if status, _ := requestRenewal(f, g); status != 403 {
				t.Fatalf("revoked grant renewal status %d", status)
			}
		})
	}
}

func TestTenantDisableRevokesWorkloadsAndGrants(t *testing.T) {
	for _, kind := range []string{"projects", "orgs"} {
		t.Run(kind, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
			db := f.s.store.db
			sibling := addTenantProject(t, f, "sibling", false)
			outside := addTenantProject(t, f, "outside", true)
			type workload struct {
				id, project, org   string
				reserved, affected bool
				serial, grant      string
			}
			boxes := []workload{
				{id: "primary", project: "poc", org: "poc", reserved: true, affected: true},
				{id: "legacy", project: "", org: "poc", affected: true},
				{id: "sibling", project: sibling.ID, org: sibling.OrgID, reserved: true, affected: kind == "orgs"},
				{id: "other", project: outside.ID, org: outside.OrgID, reserved: true},
			}
			for i := range boxes {
				item := &boxes[i]
				project := f.s.projectOf(item.project)
				n := protocol.Node{ID: "node-" + item.id, Project: project, Owner: "alice", Address: "fixture", PeerKey: key.NewNode().Public().String(), LastSeen: f.s.now()}
				b := spec(n.ID, item.id)
				b.ID, b.Owner, b.Project, b.OrgID = item.id, "alice", item.project, item.org
				b.Generation, b.Desired, b.Observed, b.Readiness, b.BootID = 1, "running", "running", "ready", "boot"
				b.WorkloadIdentity = &protocol.WorkloadIdentity{Labels: map[string]string{"job": item.id}}
				process := storedProcess{ProcessStatus: protocol.ProcessStatus{ID: "process-" + item.id, SandboxID: item.id, State: "running", Desired: "running", PID: 42}}
				if err := f.s.tx(func(tx *storeTx) error {
					if err := put(tx, "node", n.ID, n); err != nil {
						return err
					}
					if err := put(tx, "sandbox", b.ID, b); err != nil {
						return err
					}
					if err := put(tx, "managed-process", process.ID, process); err != nil {
						return err
					}
					cred, err := f.s.issueWorkload(tx, b, 600)
					if err != nil {
						return err
					}
					item.serial = cred.Serial
					if item.reserved {
						return f.s.tenant.ReserveQuota(tx, actor{project: project, orgID: item.org, subject: "alice", role: "owner"}, b)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				item.grant = tenantGrant(t, f, f.alice, project, b.ID).ID
			}
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE sandbox_id='legacy'", 0)
			tenantCall(t, f, f.alice, "poc", "DELETE", "/v1/"+kind+"/poc", nil, 200)
			// The public endpoints must reflect the commit without any node
			// heartbeat, also for a sandbox that never had a reservation.
			out := tenantJSON[struct{ Revocations []protocol.WorkloadCredential }](t, tenantCall(t, f, "", "", "GET", "/v1/pki/revocations", nil, 200))
			der := tenantCall(t, f, "", "", "GET", "/v1/pki/revocations?format=crl", nil, 200)
			crl, err := x509.ParseRevocationList(der)
			if err != nil || crl.CheckSignatureFrom(f.s.workload.cert) != nil {
				t.Fatalf("invalid signed CRL %v", err)
			}
			jsonSerials, crlSerials := map[string]bool{}, map[string]bool{}
			for _, v := range out.Revocations {
				jsonSerials[v.Serial] = true
			}
			for _, v := range crl.RevokedCertificateEntries {
				crlSerials[v.SerialNumber.Text(16)] = true
			}
			for _, item := range boxes {
				if jsonSerials[item.serial] != item.affected || crlSerials[item.serial] != item.affected {
					t.Fatalf("unexpected revocation for %s", item.id)
				}
				revoked := 0
				if item.affected {
					revoked = 1
				}
				tenantCount(t, f, "SELECT COUNT(*) FROM objects WHERE kind='revoked-grant' AND id=$1", revoked, item.grant)
				if item.reserved {
					tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE state='active' AND sandbox_id=$1", 1-revoked, item.id)
				}
				p, err := get[storedProcess](db, "managed-process", "process-"+item.id)
				if err != nil {
					t.Fatal(err)
				}
				if item.affected {
					if p.State != "unknown" || p.Reason != "TenantDisabled" || p.PID != 0 || p.Desired != "stopped" {
						t.Fatal(p.ProcessStatus)
					}
				} else if p.State != "running" || p.PID != 42 {
					t.Fatal(p.ProcessStatus)
				}
			}
			restartTenant(t, f)
			tenantCount(t, f, "SELECT COUNT(*) FROM quota_reservations WHERE org_id='poc' AND project_id='poc' AND state='active'", 0)
		})
	}
}
