package control

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func TestPortForwardLifecycleAndRenewal(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 4444, HostEndpointKey: "internal-svc"}},
	}
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}

	peerBob := key.NewNode().Public().String()
	// Unshared member rejected.
	status, _ := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerBob,
	})
	if status != http.StatusForbidden {
		t.Fatalf("unshared member status %d want 403", status)
	}

	// View-only share rejected (Decision 3A: port-forward requires access.Use).
	setShare(t, f, b.ID, "view")
	status, _ = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerBob,
	})
	if status != http.StatusForbidden {
		t.Fatalf("view collaborator status %d want 403", status)
	}

	// Device identity rejected for port-forward.
	status, _ = f.request(device, "", "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerBob,
	})
	if status != http.StatusForbidden {
		t.Fatalf("device port-forward status %d want 403", status)
	}

	// Upgrade bob to use permission.
	setShare(t, f, b.ID, "use")

	// Reserved ports & VsockForwards & invalid ports rejected.
	for _, tc := range []struct {
		name string
		req  protocol.ConnectionRequest
		want int
	}{
		{"zero port", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 0, SourcePeerKey: peerBob}, http.StatusBadRequest},
		{"oversized port", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 65536, SourcePeerKey: peerBob}, http.StatusBadRequest},
		{"ssh 22", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 22, SourcePeerKey: peerBob}, http.StatusForbidden},
		{"dns 53", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 53, SourcePeerKey: peerBob}, http.StatusForbidden},
		{"egress proxy 3128", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 3128, SourcePeerKey: peerBob}, http.StatusForbidden},
		{"vsock forward 4444", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 4444, SourcePeerKey: peerBob}, http.StatusForbidden},
		{"service id disallowed", protocol.ConnectionRequest{SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, ServiceID: "svc-x", SourcePeerKey: peerBob}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", tc.req)
			if st != tc.want {
				t.Fatalf("%s: got %d want %d (%s)", tc.name, st, tc.want, body)
			}
		})
	}

	// Valid port-forward issuance for collaborator with use permission.
	status, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerBob,
	})
	conn := decode[protocol.Connection](t, status, body, http.StatusCreated)
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	grant, err := authz.Verify(pub, conn.Grant, f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	if grant.Action != "port-forward" || grant.TargetPort != 3000 || grant.ServiceID != "" || grant.Actor != "bob" {
		t.Fatalf("unexpected grant: %+v", grant)
	}

	// Relay admission accepts port-forward grant peer.
	relayDecision(t, f, peerBob, true)

	// Renewal extends TTL and preserves Action/TargetPort/ID.
	now := grant.IssuedAt.Add(4 * time.Minute)
	renewalTime(t, f, grant, now)
	if err := bumpPolicy(f.s.store.db); err != nil {
		t.Fatal(err)
	}
	status, body = requestRenewal(f, grant)
	renewedSigned := decode[protocol.SignedGrant](t, status, body, http.StatusOK)
	renewed, err := authz.Verify(pub, renewedSigned, now)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.ID != grant.ID || renewed.Action != "port-forward" || renewed.TargetPort != 3000 || renewed.ServiceID != "" || !renewed.ExpiresAt.After(grant.ExpiresAt) || renewed.PolicyRevision <= grant.PolicyRevision {
		t.Fatalf("unexpected renewed port-forward grant: %+v", renewed)
	}

	// Downgrading share to view blocks subsequent renewal immediately.
	setShare(t, f, b.ID, "view")
	renewalTime(t, f, renewed, now.Add(time.Minute))
	status, body = requestRenewal(f, renewed)
	if status != http.StatusForbidden {
		t.Fatalf("view-downgraded renewal status %d want 403 (%s)", status, body)
	}

	// Restoring use permission then revoking the grant blocks renewal and relay admission.
	setShare(t, f, b.ID, "use")
	status, body = f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "grant", "id": grant.ID})
	decode[map[string]bool](t, status, body, http.StatusOK)
	status, _ = requestRenewal(f, renewed)
	if status != http.StatusForbidden {
		t.Fatalf("revoked grant renewal status %d want 403", status)
	}
	relayDecision(t, f, peerBob, false)
}

func TestCatalogListeningPortsVisibilityAndCleanup(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 4444, HostEndpointKey: "internal-svc"}},
	}
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}

	// Node reports listening ports including reserved/vsock/invalid ones to verify server sanitization.
	obsReport := protocol.Report{
		Observations: []protocol.Observation{{
			SandboxID:  b.ID,
			Revision:   b.Revision,
			Generation: b.Generation,
			Runtime:    protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
			Workload: &protocol.WorkloadObservation{
				ListeningPorts: []protocol.ListeningPort{
					{Port: 22, Address: "0.0.0.0", Process: "sshd"},
					{Port: 3128, Address: "127.0.0.1", Process: "egress"},
					{Port: 4444, Address: "127.0.0.1", Process: "vsock"},
					{Port: 8080, Address: "127.0.80.1", Process: "storage"},
					{Port: 5173, Address: "::1", Process: "vite"},
					{Port: 3000, Address: "127.0.0.1", Process: "node"},
				},
			},
		}},
	}
	status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", obsReport)
	decode[map[string]bool](t, status, body, http.StatusOK)

	// Owner sees sanitized ports [3000, 5173] in both /v1/catalog and /v1/sandboxes.
	status, body = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	cat := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(cat.Sandboxes) != 1 || len(cat.Sandboxes[0].ListeningPorts) != 2 ||
		cat.Sandboxes[0].ListeningPorts[0].Port != 3000 || cat.Sandboxes[0].ListeningPorts[1].Port != 5173 {
		t.Fatalf("unexpected owner catalog ports: %+v", cat.Sandboxes)
	}

	// View-only collaborator does NOT see listening ports.
	setShare(t, f, b.ID, "view")
	status, body = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	bobView := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(bobView.Sandboxes) != 1 || len(bobView.Sandboxes[0].ListeningPorts) != 0 {
		t.Fatalf("view collaborator leaked listening ports: %+v", bobView.Sandboxes)
	}

	// Use collaborator sees listening ports.
	setShare(t, f, b.ID, "use")
	status, body = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	bobUse := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(bobUse.Sandboxes) != 1 || len(bobUse.Sandboxes[0].ListeningPorts) != 2 {
		t.Fatalf("use collaborator missing listening ports: %+v", bobUse.Sandboxes)
	}

	// When sandbox stops, stale listening ports are cleared and never returned.
	stopReport := protocol.Report{
		Observations: []protocol.Observation{{
			SandboxID:  b.ID,
			Revision:   b.Revision,
			Generation: b.Generation,
			Runtime:    protocol.RuntimeState{ID: b.ID, State: "stopped", Ready: false},
		}},
	}
	status, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", stopReport)
	decode[map[string]bool](t, status, body, http.StatusOK)
	status, body = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	catStopped := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(catStopped.Sandboxes) != 1 || len(catStopped.Sandboxes[0].ListeningPorts) != 0 {
		t.Fatalf("stopped sandbox returned stale listening ports: %+v", catStopped.Sandboxes)
	}
}
