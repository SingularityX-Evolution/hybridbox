package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestIdleCommandsReadInventoryOnceWithoutTransaction(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	other, _ := f.readyNode()
	// A pending operation on a different node must not force this node into a
	// transaction. Completed and obsolete-revision operations do not either.
	f.create(other, "other", f.bob, "other-create")
	b := protocol.Sandbox{ID: "sbx-idle", NodeID: n.ID, Revision: 3}
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	for _, op := range []protocol.Operation{
		{ID: "op-finished", NodeID: n.ID, SandboxID: b.ID, State: "succeeded", ExpectedRevision: 3},
		{ID: "op-obsolete", NodeID: n.ID, SandboxID: b.ID, State: "pending", ExpectedRevision: 2},
	} {
		if err := put(f.s.store.db, "operation", op.ID, op); err != nil {
			t.Fatal(err)
		}
	}
	trace := trackStoreQueries(t, f)
	status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, 200)
	if len(desired.Commands) != 0 || len(desired.Sandboxes) != 1 || desired.Commands == nil || desired.RevokedGrants == nil {
		t.Fatalf("wrong idle desired state: %+v", desired)
	}
	queries, begins := trace.snapshot()
	if len(queries) != 4 || begins != 0 || !strings.HasPrefix(queries[2], "SELECT kind,id,data FROM objects") {
		t.Fatalf("idle poll should use two identity reads, inventory and policy with no transaction: queries=%v begins=%d", queries, begins)
	}
}

func TestCommandsCancelRevokedActorAndPreserveStorageProfiles(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	revoked := f.create(n, "revoked", f.bob, "revoked-create")
	allowed := f.create(n, "allowed", f.alice, "allowed-create")
	profile := protocol.StorageProfile{ID: "required-data", SecretRef: "private-credential-reference", MetaURL: "sqlite3:///workspace/meta.db"}
	if err := put(f.s.store.db, "storage", profile.ID, profile); err != nil {
		t.Fatal(err)
	}
	b, err := get[protocol.Sandbox](f.s.store.db, "sandbox", allowed.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	b.Mounts = []protocol.Mount{{Dataset: profile.ID, Target: "/data/shared", Required: true}}
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	// A persisted revocation must be consulted on this very poll, even though
	// the actor still has an operator role in the control configuration.
	if err := put(f.s.store.db, "revoked-member", "bob", "bob"); err != nil {
		t.Fatal(err)
	}
	trace := trackStoreQueries(t, f)
	status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, 200)
	if len(desired.Commands) != 1 || desired.Commands[0].Operation.ID != allowed.ID || len(desired.Commands[0].StorageProfiles) != 1 || desired.Commands[0].StorageProfiles[0] != profile {
		t.Fatalf("authorization or required profile changed: %+v", desired.Commands)
	}
	op, err := get[protocol.Operation](f.s.store.db, "operation", revoked.ID)
	if err != nil || op.State != "cancelled" || op.Error != "operation actor is no longer authorized" {
		t.Fatalf("revocation did not persist cancellation: %+v %v", op, err)
	}
	_, begins := trace.snapshot()
	if begins != 1 {
		t.Fatalf("pending command poll must use one transaction, got %d", begins)
	}
}

func TestCommandsFailClosedOnRevocationReadError(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	f.create(n, "pending", f.bob, "pending-create")
	trace := trackStoreQueries(t, f)
	trace.fail = "kind='revoked-member'"
	w := httptest.NewRecorder()
	err := f.s.commands(w, httptest.NewRequest("GET", "/v1/nodes/self/commands", nil), actor{node: &n})
	if err == nil || w.Body.Len() != 0 {
		t.Fatalf("failed revocation read authorized a command: err=%v body=%s", err, w.Body.String())
	}
}

func TestCancelledDeviceRequestDoesNotReadOrMutateStore(t *testing.T) {
	f := newFixture(t, "operator")
	_, device := f.readyNode()
	trace := trackStoreQueries(t, f)
	cert := device.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("POST", "/v1/nodes/self/reports", bytes.NewBufferString(`{}`)).WithContext(ctx)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	w := httptest.NewRecorder()
	f.s.mu.Lock()
	done := make(chan struct{})
	go func() { f.s.serve(w, r); close(done) }()
	cancel()
	f.s.mu.Unlock()
	<-done
	queries, begins := trace.snapshot()
	if len(queries) != 0 || begins != 0 {
		t.Fatalf("cancelled request touched state: queries=%v begins=%d", queries, begins)
	}
}
