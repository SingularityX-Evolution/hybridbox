package control

import (
	"crypto/ed25519"
	"net/http"
	"strconv"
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
	status, body = f.request(f.client, f.alice, "GET", "/v1/sandboxes", "", nil)
	boxes := decode[[]protocol.Sandbox](t, status, body, http.StatusOK)
	if len(boxes) != 1 || len(boxes[0].ListeningPorts) != 2 {
		t.Fatalf("unexpected owner /v1/sandboxes ports: %+v", boxes)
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

	// P2-03: Fake clock advancing >30s without fresh heartbeat expires stale cached ports.
	baseNow := f.s.now()
	f.s.now = func() time.Time { return baseNow.Add(31 * time.Second) }
	status, body = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	catExpired := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(catExpired.Sandboxes) != 1 || len(catExpired.Sandboxes[0].ListeningPorts) != 0 {
		t.Fatalf("stale ports returned after 30s offline window: %+v", catExpired.Sandboxes)
	}
	f.s.now = func() time.Time { return baseNow }

	// Re-report ports, then queue stop lifecycle action -> cache clears immediately on commit.
	status, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", obsReport)
	decode[map[string]bool](t, status, body, http.StatusOK)
	status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/actions", "stop-clears-ports", protocol.ActionRequest{
		Action: "stop", ExpectedRevision: b.Revision,
	})
	decode[protocol.Operation](t, status, body, http.StatusAccepted)
	if _, stillCached := f.s.listeningPorts[b.ID]; stillCached {
		t.Fatal("stop lifecycle action did not clear listeningPorts cache")
	}

	// Verify /v1/nodes/self/commands advertises SupportsListeningPorts capability (P1-08).
	status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, http.StatusOK)
	if !desired.SupportsListeningPorts {
		t.Fatal("control plane Desired did not advertise supports_listening_ports")
	}
}

func TestPortForwardLegacyServiceAndConnectReservedPortsConsistency(t *testing.T) {
	f := newFixture(t, "operator")
	b, _ := sharingSandbox(t, f)
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 4444, HostEndpointKey: "internal-svc"}},
	}
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}

	// Registering reserved ports or VsockForwards via legacy POST /v1/services is rejected.
	for _, port := range []int{22, 53, 3128, 4444} {
		st, body := f.request(f.client, f.alice, "POST", "/v1/services", "", protocol.Service{
			SandboxID: b.ID, Name: "bad-svc", Port: port,
		})
		if st != http.StatusForbidden {
			t.Fatalf("POST /v1/services port %d got %d want 403 (%s)", port, st, body)
		}
	}

	// Pre-existing DB service row pointing to a reserved port is also rejected at POST /v1/connections connect.
	legacyBad := protocol.Service{ID: "svc-legacy-3128", SandboxID: b.ID, Name: "legacy", Port: 3128, Project: b.Project, Owner: b.Owner}
	if err := put(f.s.store.db, "service", legacyBad.ID, legacyBad); err != nil {
		t.Fatal(err)
	}
	st, body := f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "connect", ServiceID: legacyBad.ID, SourcePeerKey: key.NewNode().Public().String(),
	})
	if st != http.StatusForbidden {
		t.Fatalf("legacy connect to reserved port got %d want 403 (%s)", st, body)
	}

	// Normal application port succeeds for legacy service + connect.
	st, body = f.request(f.client, f.alice, "POST", "/v1/services", "", protocol.Service{
		SandboxID: b.ID, Name: "app-http", Port: 8080,
	})
	svc := decode[protocol.Service](t, st, body, http.StatusCreated)
	st, body = f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "connect", ServiceID: svc.ID, SourcePeerKey: key.NewNode().Public().String(),
	})
	decode[protocol.Connection](t, st, body, http.StatusCreated)
}

func TestPortForwardDERPMeteringAttributionAndRenewalRecovery(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-secret-pf-0123456789"
	b, _ := sharingSandbox(t, f)
	node, err := get[protocol.Node](f.s.store.db, "node", b.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	setShare(t, f, b.ID, "use")

	t0 := time.Now().UTC().Truncate(time.Millisecond)
	f.s.now = func() time.Time { return t0 }
	node.LastSeen = t0
	if err := put(f.s.store.db, "node", node.ID, node); err != nil {
		t.Fatal(err)
	}

	// Issue two port-forward grants (3000 and 5173) on the SAME sandbox sharing one client peer.
	peerClient := key.NewNode().Public().String()
	st, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerClient,
	})
	conn3000 := decode[protocol.Connection](t, st, body, http.StatusCreated)
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	g3000, err := authz.Verify(pub, conn3000.Grant, t0)
	if err != nil {
		t.Fatal(err)
	}
	st, body = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 5173, SourcePeerKey: peerClient,
	})
	decode[protocol.Connection](t, st, body, http.StatusCreated)

	// Renew g3000 at t0 + 4m so stored grant.IssuedAt moves to t0+4m.
	tRenew := t0.Add(4 * time.Minute)
	renewalTime(t, f, g3000, tRenew)
	st, body = requestRenewal(f, g3000)
	decode[protocol.SignedGrant](t, st, body, http.StatusOK)

	// Advance clock to t0 + 4m35s so report windows ending at t0+4m30s are not in the future.
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + 35*time.Second) }

	// Report 1: Source client peer covering a cross-renewal window [t0+3m, t0+4m30s].
	// Must recover original IssuedAt from audit and attribute to b.ID!
	sendReport := func(id, peer string, wStart, wEnd time.Time, up, down int64, want int) {
		t.Helper()
		rep := protocol.RelayUsageReport{
			ReportID: id, RelayID: "sbx-edge:test", PeerKey: peer,
			BytesUp: up, BytesDown: down, WindowStart: wStart, WindowEnd: wEnd,
		}
		status, raw := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", rep)
		if status != want {
			t.Fatalf("%s: got %d want %d: %s", id, status, want, raw)
		}
	}
	sendReport("pf-src-cross-renew", peerClient, t0.Add(3*time.Minute), t0.Add(4*time.Minute+30*time.Second), 100, 250, http.StatusCreated)
	entry, found, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:pf-src-cross-renew:total")
	if err != nil || !found || entry.SandboxID != b.ID || entry.Delta != 350 {
		t.Fatalf("source peer cross-renewal ledger mismatch: found=%v entry=%+v err=%v", found, entry, err)
	}

	// Report 2: Target node peer in [t0+4m10s, t0+4m20s] with both 3000 and 5173 grants on same sandbox.
	sendReport("pf-dst-multiport", node.PeerKey, t0.Add(4*time.Minute+10*time.Second), t0.Add(4*time.Minute+20*time.Second), 50, 75, http.StatusCreated)
	entry2, found2, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:pf-dst-multiport:total")
	if err != nil || !found2 || entry2.SandboxID != b.ID || entry2.Delta != 125 {
		t.Fatalf("target node multi-port ledger mismatch: found=%v entry=%+v err=%v", found2, entry2, err)
	}

	// Report 3: Overlapping port-forward grant for a DIFFERENT sandbox on the same peer -> 409 conflict.
	otherOp := f.create(node, "other-pf-vm", f.alice, "create-other-pf")
	otherGrant := protocol.Grant{
		ID: protocol.NewID("grant"), Project: b.Project, Actor: "alice", Action: "port-forward", TargetPort: 3000,
		SourcePeerKey: peerClient, TargetNodeID: node.ID, TargetSandboxID: otherOp.SandboxID, TargetGeneration: 1,
		IssuedAt: t0, ExpiresAt: tRenew.Add(5 * time.Minute),
	}
	if err := put(f.s.store.db, "grant", otherGrant.ID, otherGrant); err != nil {
		t.Fatal(err)
	}
	sendReport("pf-conflict-multi-sbx", peerClient, t0.Add(4*time.Minute+15*time.Second), t0.Add(4*time.Minute+25*time.Second), 10, 10, http.StatusConflict)
}

func TestControlNodeEventsWakesImmediatelyOnRevocation(t *testing.T) {
	f := newFixture(t, "operator")
	b, device := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")

	peer := key.NewNode().Public().String()
	st, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peer,
	})
	conn := decode[protocol.Connection](t, st, body, http.StatusCreated)
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	g, err := authz.Verify(pub, conn.Grant, f.s.now())
	if err != nil {
		t.Fatal(err)
	}

	// Capture baseline seq.
	st, body = f.request(device, "", "GET", "/v1/nodes/self/events?after=0&timeout_ms=50", "", nil)
	base := decode[protocol.NodeEvents](t, st, body, http.StatusOK)

	// Start long-poll waiting for next revocation event.
	type res struct {
		status int
		body   []byte
		dur    time.Duration
	}
	ch := make(chan res, 1)
	go func() {
		start := time.Now()
		s, raw := f.request(device, "", "GET", "/v1/nodes/self/events?after="+strconv.FormatUint(base.Seq, 10)+"&timeout_ms=5000", "", nil)
		ch <- res{s, raw, time.Since(start)}
	}()

	time.Sleep(40 * time.Millisecond)
	revokeStart := time.Now()
	st, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+b.ID+"/shares/revoke", "", map[string]string{"subject": "bob"})
	decode[protocol.SandboxShares](t, st, body, http.StatusOK)

	got := <-ch
	ev := decode[protocol.NodeEvents](t, got.status, got.body, http.StatusOK)
	if time.Since(revokeStart) > 500*time.Millisecond {
		t.Fatalf("event push took too long after revoke: %v", time.Since(revokeStart))
	}
	found := false
	for _, id := range ev.RevokedGrants {
		if id == g.ID {
			found = true
			break
		}
	}
	if !found || ev.Seq <= base.Seq {
		t.Fatalf("node event missed revoked grant %s: %+v", g.ID, ev)
	}
}
