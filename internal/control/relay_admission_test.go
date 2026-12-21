package control

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func relayDecision(t *testing.T, f *fixture, peer string, want bool) {
	t.Helper()
	status, body := f.request(f.client, "", "POST", "/v1/relay-admission", "", map[string]string{"node_public": peer})
	decision := decode[map[string]bool](t, status, body, 200)
	if len(decision) != 1 || decision["allow"] != want || bytes.Contains(body, []byte(peer)) {
		t.Fatalf("unexpected relay decision: %s", body)
	}
}

func TestRelayAdmissionNodeAndGrantLifetimes(t *testing.T) {
	f := newFixture(t, "operator")
	status, _ := f.request(f.client, "", "POST", "/v1/relay-admission", "", map[string]string{"node_public": "not-a-key"})
	if status != http.StatusBadRequest {
		t.Fatal("invalid key admitted")
	}
	relayDecision(t, f, key.NewNode().Public().String(), false)
	n, _ := f.readyNode()
	n.Address, n.PeerKey = "private-relay-fixture", key.NewNode().Public().String()
	n.LastSeen = time.Now()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, n.PeerKey, true)
	peer := key.NewNode().Public().String()
	now := time.Now()
	g := protocol.Grant{ID: protocol.NewID("grant"), Actor: "bob", Project: f.cfg.Project, SourcePeerKey: peer, TargetNodeID: n.ID, TargetSandboxID: protocol.NewID("sbx"), TargetGeneration: 1, Action: "exec", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, peer, true)
	if err := put(f.s.store.db, "revoked-grant", g.ID, g.ID); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, peer, false)
	g.ID, g.ExpiresAt = protocol.NewID("grant"), now.Add(-time.Second)
	if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, peer, false)
	g.ID, g.ExpiresAt = protocol.NewID("grant"), now.Add(time.Minute)
	if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "revoked-member", "bob", true); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, peer, false)
	if err := put(f.s.store.db, "revoked-member", n.Owner, true); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, n.PeerKey, false)
}

func TestRelayAdmissionRequiresProjectNodeLeaseAndFailsClosed(t *testing.T) {
	f := newFixture(t, "operator")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	instance := protocol.NewID("agent")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: instance})
	lease := decode[protocol.NodeLease](t, status, body, 200)
	n := en.Node
	n.Address, n.PeerKey = "private-relay-fixture", key.NewNode().Public().String()
	n.LastSeen = time.Now()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	relayDecision(t, f, n.PeerKey, true)
	f.s.now = func() time.Time { return lease.ExpiresAt.Add(time.Second) }
	relayDecision(t, f, n.PeerKey, false)
	f.s.now = time.Now
	if err := f.s.store.db.pool.Close(); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, "", "POST", "/v1/relay-admission", "", map[string]string{"node_public": n.PeerKey})
	if status != 503 || bytes.Contains(body, []byte(`"allow":true`)) {
		t.Fatalf("database failure did not deny admission: %d %s", status, body)
	}
}
