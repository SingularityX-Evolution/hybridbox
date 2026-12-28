package control

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func sharingSandbox(t *testing.T, f *fixture) (protocol.Sandbox, *http.Client) {
	t.Helper()
	n, device := f.readyNode()
	op := f.create(n, "shared-vm", f.alice, "create-shared")
	status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-share"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	n, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	if err != nil {
		t.Fatal(err)
	}
	n.Address, n.PeerKey, n.LastSeen = "private-transport", key.NewNode().Public().String(), time.Now()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	b, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	return b, device
}

func setShare(t *testing.T, f *fixture, id, permission string) {
	t.Helper()
	status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+id+"/shares", "", map[string]string{"subject": "bob", "permission": permission})
	value := decode[struct {
		Shares []map[string]string `json:"shares"`
	}](t, status, body, 200)
	if len(value.Shares) != 1 || value.Shares[0]["subject"] != "bob" || value.Shares[0]["permission"] != permission {
		t.Fatalf("wrong shares: %s", body)
	}
}

func TestSandboxSharingPermissionMatrix(t *testing.T) {
	for _, permission := range []string{"view", "use", "manage"} {
		t.Run(permission, func(t *testing.T) {
			f := newFixture(t, "operator")
			b, device := sharingSandbox(t, f)
			setShare(t, f, b.ID, permission)
			status, body := f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
			catalog := decode[struct {
				Sandboxes []struct {
					ID     string          `json:"id"`
					Access map[string]bool `json:"access"`
				} `json:"sandboxes"`
				Operations []protocol.Operation `json:"operations"`
			}](t, status, body, 200)
			if len(catalog.Sandboxes) != 1 || catalog.Sandboxes[0].ID != b.ID || len(catalog.Operations) != 1 {
				t.Fatalf("shared catalog missing: %s", body)
			}
			a := catalog.Sandboxes[0].Access
			if !a["view"] || a["use"] != (permission != "view") || a["manage"] != (permission == "manage") || a["share"] || a["delete"] {
				t.Fatalf("wrong access: %v", a)
			}
			status, body = f.request(f.client, f.bob, "GET", "/v1/sandboxes", "", nil)
			if status != 200 || !strings.Contains(string(body), b.ID) {
				t.Fatalf("shared list: %d %s", status, body)
			}
			status, body = f.request(f.client, f.bob, "GET", "/v1/operations/"+catalog.Operations[0].ID, "", nil)
			decode[protocol.Operation](t, status, body, 200)
			for _, route := range []string{"/shares", "/shares/revoke"} {
				status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+route, "", map[string]string{"subject": "alice", "permission": "manage"})
				if status != 403 {
					t.Fatalf("recipient changed shares: %d", status)
				}
			}
			status, _ = f.request(f.client, f.bob, "GET", "/v1/sandboxes/"+b.ID+"/shares", "", nil)
			if status != 403 {
				t.Fatalf("recipient read share roster: %d", status)
			}
			status, body = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: b.ID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
			want := 201
			if permission == "view" {
				want = 403
			}
			if status != want {
				t.Fatalf("exec %d want %d: %s", status, want, body)
			}
			status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "share-delete", protocol.ActionRequest{Action: "delete-compute", ExpectedRevision: b.Revision})
			if status != 403 {
				t.Fatalf("recipient deleted compute: %d", status)
			}
			status, body = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "share-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision})
			want = 403
			if permission == "manage" {
				want = 202
			}
			if status != want {
				t.Fatalf("stop %d want %d: %s", status, want, body)
			}
			if permission == "manage" {
				op := decode[protocol.Operation](t, status, body, 202)
				status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
				desired := decode[protocol.Desired](t, status, body, 200)
				if len(desired.Commands) != 1 || desired.Commands[0].Operation.ID != op.ID {
					t.Fatalf("shared manager command not dispatched: %+v", desired.Commands)
				}
			}
		})
	}
}

func TestSandboxSharingRejectsInvalidRecipientsAndViewerEscalation(t *testing.T) {
	f := newFixture(t, "viewer")
	b, device := sharingSandbox(t, f)
	for _, request := range []map[string]string{{"subject": "unknown", "permission": "view"}, {"subject": "alice", "permission": "view"}, {"subject": "bob", "permission": "owner"}, {"subject": "bob", "permission": "use"}, {"subject": "bob", "permission": "manage"}, {"subject": "", "permission": "view"}} {
		status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares", "", request)
		if status != 400 {
			t.Fatalf("invalid sharing status %d: %s", status, body)
		}
	}
	setShare(t, f, b.ID, "view")
	status, body := f.request(f.client, f.bob, "GET", "/v1/members", "", nil)
	members := decode[[]map[string]string](t, status, body, 200)
	if len(members) != 2 || members[0]["subject"] != "alice" || members[1]["subject"] != "bob" {
		t.Fatalf("unexpected active member list: %s", body)
	}
	status, _ = f.request(device, "", "GET", "/v1/members", "", nil)
	if status != 403 {
		t.Fatalf("device received members: %d", status)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, status, body, 200)
	status, body = f.request(f.client, f.alice, "GET", "/v1/members", "", nil)
	members = decode[[]map[string]string](t, status, body, 200)
	if len(members) != 1 || members[0]["subject"] != "alice" {
		t.Fatalf("revoked member discoverable: %s", body)
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares", "", map[string]string{"subject": "bob", "permission": "view"})
	if status != 400 {
		t.Fatalf("revoked member reshared: %d", status)
	}
	status, _ = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	if status != 403 {
		t.Fatalf("revoked member still has access: %d", status)
	}
}

func TestSandboxShareDowngradeAndRevokeInvalidateGrants(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	status, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: b.ID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
	conn := decode[protocol.Connection](t, status, body, 201)
	g, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "queued-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision})
	op := decode[protocol.Operation](t, status, body, 202)
	setShare(t, f, b.ID, "view")
	status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, 200)
	if len(desired.Commands) != 0 || len(desired.RevokedGrants) != 1 || desired.RevokedGrants[0] != g.ID || desired.PolicyRevision <= g.PolicyRevision {
		t.Fatalf("downgrade left authority: %+v", desired)
	}
	stored, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || stored.State != "cancelled" {
		t.Fatalf("queued operation retained: %+v %v", stored, err)
	}
	for i := 0; i < 2; i++ {
		status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
		shares := decode[struct {
			Shares []any `json:"shares"`
		}](t, status, body, 200)
		if shares.Shares == nil || len(shares.Shares) != 0 {
			t.Fatalf("revoke response: %s", body)
		}
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	catalog := decode[protocol.Catalog](t, status, body, 200)
	if len(catalog.Sandboxes) != 0 || len(catalog.Operations) != 0 {
		t.Fatalf("revoked resource remains visible: %s", body)
	}
	status, _ = f.request(f.client, f.bob, "GET", "/v1/operations/"+op.ID, "", nil)
	if status != 404 {
		t.Fatalf("revoked actor can still read operation: %d", status)
	}
}

func TestSandboxSharingPersistsAndDoesNotPersistActorAccess(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	status, body := f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	decode[protocol.Catalog](t, status, body, 200)
	var raw []byte
	if err := f.s.store.db.QueryRow("SELECT data FROM objects WHERE kind='sandbox' AND id=$1", b.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["access"]; ok {
		t.Fatal("actor-specific access persisted")
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	status, body = f.request(f.client, f.bob, "GET", "/v1/sandboxes", "", nil)
	if status != 200 || !strings.Contains(string(body), b.ID) {
		t.Fatalf("share lost after restart: %d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/sandboxes/"+b.ID+"/shares", "", nil)
	shares := decode[struct {
		Shares []map[string]string `json:"shares"`
	}](t, status, body, 200)
	if len(shares.Shares) != 1 || shares.Shares[0]["permission"] != "use" {
		t.Fatalf("share list lost: %s", body)
	}
}

func TestSandboxSharingCatalogReadsOneInventory(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	trace := trackStoreQueries(t, f)
	status, body := f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	catalog := decode[protocol.Catalog](t, status, body, 200)
	if len(catalog.Sandboxes) != 1 {
		t.Fatalf("shared instance missing: %s", body)
	}
	queries, begins := trace.snapshot()
	if len(queries) != 2 || begins != 0 {
		t.Fatalf("sharing introduced per-instance database calls: %v", queries)
	}
}

func TestSandboxSharingAccessIsCurrentAndFailsClosed(t *testing.T) {
	for _, role := range []string{"operator", "viewer"} {
		t.Run(role, func(t *testing.T) {
			f := newFixture(t, role)
			b, _ := sharingSandbox(t, f)
			path := "/v1/sandboxes/" + b.ID + "/access"
			status, _ := f.request(f.client, f.bob, "GET", path, "", nil)
			if status != 404 {
				t.Fatalf("private instance access exposed: %d", status)
			}
			status, _ = f.request(f.client, f.bob, "GET", "/v1/sandboxes/sbx-missing/access", "", nil)
			if status != 404 {
				t.Fatalf("missing instance access: %d", status)
			}
			permission := "use"
			if role == "viewer" {
				permission = "view"
			}
			setShare(t, f, b.ID, permission)
			status, body := f.request(f.client, f.bob, "GET", path, "", nil)
			access := decode[protocol.SandboxAccess](t, status, body, 200)
			if !access.View || access.Use != (role == "operator") || access.Manage || access.Share || access.Delete {
				t.Fatalf("unexpected access: %+v", access)
			}
			trace := trackStoreQueries(t, f)
			trace.fail = "SELECT data FROM objects"
			status, _ = f.request(f.client, f.bob, "GET", path, "", nil)
			if status != 503 {
				t.Fatalf("policy failure did not fail closed: %d", status)
			}
			trace.fail = ""
			status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
			decode[protocol.SandboxShares](t, status, body, 200)
			status, _ = f.request(f.client, f.bob, "GET", path, "", nil)
			if status != 404 {
				t.Fatalf("revoked sharing access retained: %d", status)
			}
		})
	}
}

func TestSandboxSharingRevokesOnlyRecipientTargetGrants(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	for _, grant := range []protocol.Grant{
		{ID: "grant-target", Actor: "bob", TargetSandboxID: b.ID, ExpiresAt: time.Now().Add(time.Minute)},
		{ID: "grant-owner", Actor: "alice", TargetSandboxID: b.ID, ExpiresAt: time.Now().Add(time.Minute)},
		{ID: "grant-other", Actor: "bob", TargetSandboxID: "sbx-other", ExpiresAt: time.Now().Add(time.Minute)},
	} {
		if err := put(f.s.store.db, "grant", grant.ID, grant); err != nil {
			t.Fatal(err)
		}
	}
	status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
	decode[protocol.SandboxShares](t, status, body, 200)
	revoked, err := list[string](f.s.store.db, "revoked-grant")
	if err != nil || len(revoked) != 1 || revoked[0] != "grant-target" {
		t.Fatalf("wrong grant scope: %v %v", revoked, err)
	}
}

func TestSandboxSharingOwnerMayShareWithoutProjectAdmin(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	// Resource ownership, not administrator membership, authorizes sharing.
	f.s.cfg.Members["alice"] = "operator"
	setShare(t, f, b.ID, "manage")
	status, body := f.request(f.client, f.alice, "GET", "/v1/sandboxes/"+b.ID+"/access", "", nil)
	access := decode[protocol.SandboxAccess](t, status, body, 200)
	if !access.Share || !access.Delete || !access.Manage {
		t.Fatalf("owner lost authority: %+v", access)
	}
}

func TestSandboxSharingRejectsAdministratorGrantWithoutChangingInheritedAccess(t *testing.T) {
	f := newFixture(t, "owner")
	b, _ := sharingSandbox(t, f)
	for _, permission := range []string{"view", "use", "manage"} {
		status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares", "", map[string]string{"subject": "bob", "permission": permission})
		failure := decode[map[string]string](t, status, body, 400)
		if failure["code"] != "invalid_share" {
			t.Fatalf("administrator grant error: %s", body)
		}
	}
	status, body := f.request(f.client, f.alice, "GET", "/v1/sandboxes/"+b.ID+"/shares", "", nil)
	shares := decode[protocol.SandboxShares](t, status, body, 200)
	if len(shares.Shares) != 0 {
		t.Fatalf("administrator received an explicit share: %+v", shares)
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/sandboxes/"+b.ID+"/access", "", nil)
	access := decode[protocol.SandboxAccess](t, status, body, 200)
	if !access.View || !access.Use || !access.Manage || !access.Share || !access.Delete {
		t.Fatalf("administrator lost inherited access: %+v", access)
	}
}

func TestSandboxShareCanBeRevokedAfterRecipientBecomesAdministrator(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "view")
	f.s.cfg.Members["bob"] = "owner"
	status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
	shares := decode[protocol.SandboxShares](t, status, body, 200)
	if len(shares.Shares) != 0 {
		t.Fatalf("obsolete administrator share retained: %+v", shares)
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/sandboxes/"+b.ID+"/access", "", nil)
	access := decode[protocol.SandboxAccess](t, status, body, 200)
	if !access.View || !access.Use || !access.Manage || !access.Share || !access.Delete {
		t.Fatalf("removing obsolete share changed inherited access: %+v", access)
	}
}

func TestSandboxSharingCannotCreateDurableLinksOrRegisterServices(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	status, body := f.request(f.client, f.alice, "POST", "/v1/services", "", protocol.Service{SandboxID: b.ID, Name: "web", Port: 8080})
	service := decode[protocol.Service](t, status, body, 201)
	status, body = f.request(f.client, f.bob, "GET", "/v1/services", "", nil)
	services := decode[[]protocol.Service](t, status, body, 200)
	if len(services) != 1 || services[0].ID != service.ID {
		t.Fatalf("shared service missing: %s", body)
	}
	status, body = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: b.ID, Action: "connect", ServiceID: service.ID, SourcePeerKey: key.NewNode().Public().String()})
	decode[protocol.Connection](t, status, body, 201)
	status, _ = f.request(f.client, f.bob, "POST", "/v1/services", "", protocol.Service{SandboxID: b.ID, Name: "other", Port: 8081})
	if status != 403 {
		t.Fatalf("shared manager registered service: %d", status)
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/links", "", protocol.Link{SourceSandboxID: b.ID, TargetSandboxID: "sbx-other", ServiceID: service.ID, ListenPort: 8080})
	if status != 403 {
		t.Fatalf("shared manager created durable link: %d", status)
	}
}

func TestSandboxShareMutationRollsBackWhenGrantRevocationFails(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	grant := protocol.Grant{ID: "grant-rollback", Actor: "bob", TargetSandboxID: b.ID, ExpiresAt: time.Now().Add(time.Minute)}
	if err := put(f.s.store.db, "grant", grant.ID, grant); err != nil {
		t.Fatal(err)
	}
	before, err := policyRevision(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.store.db.Exec("CREATE TRIGGER fail_share_revoke BEFORE INSERT ON objects WHEN NEW.kind='revoked-grant' BEGIN SELECT RAISE(ABORT, 'injected revoke failure'); END"); err != nil {
		t.Fatal(err)
	}
	status, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
	if status < 500 {
		t.Fatalf("failed transaction reported success: %d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/sandboxes/"+b.ID+"/shares", "", nil)
	shares := decode[protocol.SandboxShares](t, status, body, 200)
	if len(shares.Shares) != 1 || shares.Shares[0].Permission != "use" {
		t.Fatalf("share mutated despite rollback: %+v", shares)
	}
	after, err := policyRevision(f.s.store.db)
	if err != nil || after != before {
		t.Fatalf("policy changed despite rollback: %d %d %v", before, after, err)
	}
}

func TestSandboxSharingIsLimitedToOneInstanceAndRejectsForgedAccess(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	n, err := get[protocol.Node](f.s.store.db, "node", b.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	other := f.create(n, "private-vm", f.alice, "other-private")
	status, _ := f.request(f.client, f.bob, "GET", "/v1/sandboxes/"+other.SandboxID+"/access", "", nil)
	if status != 404 {
		t.Fatalf("sharing leaked to another instance: %d", status)
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+other.SandboxID+"/actions", "cross-instance", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	if status != 404 {
		t.Fatalf("shared management leaked to another instance: %d", status)
	}
	status, _ = f.request(device, "", "POST", "/v1/sandboxes/"+b.ID+"/shares", "", map[string]string{"subject": "bob", "permission": "manage"})
	if status != 403 {
		t.Fatalf("device could grant shares: %d", status)
	}
	forged := spec(n.ID, "forged")
	forged.Access = &protocol.SandboxAccess{View: true, Use: true, Manage: true, Share: true, Delete: true}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes", "forged-access", forged)
	if status != 400 {
		t.Fatalf("client-managed access accepted: %d", status)
	}
}

func TestSandboxSharedCommandRechecksCurrentPermissionAtDispatch(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "manage")
	status, body := f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "dispatch-recheck", protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision})
	op := decode[protocol.Operation](t, status, body, 202)
	// Bypass mutation-time cancellation deliberately: dispatch must enforce
	// the authoritative current permission independently, even on recovery.
	if err := put(f.s.store.db, "sandbox-shares", b.ID, protocol.SandboxShares{Shares: []protocol.SandboxShare{{Subject: "bob", Permission: "view"}}}); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, 200)
	if len(desired.Commands) != 0 {
		t.Fatalf("stale manager command dispatched: %+v", desired.Commands)
	}
	stored, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if err != nil || stored.State != "cancelled" {
		t.Fatalf("stale command not cancelled: %+v %v", stored, err)
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "dispatch-recheck", protocol.ActionRequest{Action: "stop", ExpectedRevision: b.Revision})
	if status != 403 {
		t.Fatalf("idempotency replay bypassed current permission: %d", status)
	}
}

func TestSharedCatalogPreservesWorkloadBoundary(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	base := "/v1/sandboxes/" + b.ID
	status, raw := f.request(f.client, f.alice, "POST", base+"/processes", "shared-workload-test", protocol.ProcessRequest{
		Name: "trader", Argv: []string{"/bin/true"}, RestartPolicy: "on-failure",
	})
	proc := decode[protocol.ProcessStatus](t, status, raw, 202)
	for _, permission := range []string{"view", "use", "manage"} {
		setShare(t, f, b.ID, permission)
		status, raw = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
		catalog := decode[protocol.Catalog](t, status, raw, 200)
		if len(catalog.Sandboxes) != 1 || len(catalog.Operations) == 0 || len(catalog.Processes) != 0 {
			t.Errorf("%s catalog must show sandbox and lifecycle, not managed processes", permission)
		}
		status, _ = f.request(f.client, f.bob, "GET", base+"/processes", "", nil)
		if status != 404 {
			t.Fatalf("%s received private process list: %d", permission, status)
		}
		status, _ = f.request(f.client, f.bob, "POST", base+"/credentials", "shared-rotation", map[string]int{})
		if status != 404 {
			t.Fatalf("%s reached credential rotation: %d", permission, status)
		}
	}
	status, raw = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	owned := decode[protocol.Catalog](t, status, raw, 200)
	if len(owned.Processes) != 1 || owned.Processes[0].ID != proc.ID {
		t.Fatal("owner lost managed process status")
	}
}
