package control

import (
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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
	decode[protocol.ReportReceipt](t, status, body, http.StatusOK)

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

	// B5: Fake clock advancing >30s without fresh heartbeat expires AND deletes cached entry.
	baseNow := f.s.now()
	f.s.now = func() time.Time { return baseNow.Add(31 * time.Second) }
	status, body = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	catExpired := decode[protocol.Catalog](t, status, body, http.StatusOK)
	if len(catExpired.Sandboxes) != 1 || len(catExpired.Sandboxes[0].ListeningPorts) != 0 {
		t.Fatalf("stale ports returned after 30s offline window: %+v", catExpired.Sandboxes)
	}
	if _, stillPresent := f.s.listeningPorts[b.ID]; stillPresent {
		t.Fatal("expired listeningPorts entry was not deleted from map after 31s offline window")
	}
	f.s.now = func() time.Time { return baseNow }

	// B5: Delegated collaborator stop operation committed on GET /v1/nodes/self/commands
	// must clear cached listeningPorts immediately after commit.
	status, body = f.request(device, "", "POST", "/v1/nodes/self/reports", "", obsReport)
	decode[protocol.ReportReceipt](t, status, body, http.StatusOK)
	if _, ok := f.s.listeningPorts[b.ID]; !ok {
		t.Fatal("expected listeningPorts entry after re-report")
	}
	setShare(t, f, b.ID, "manage")
	status, body = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+b.ID+"/actions", "delegated-stop-clears-ports", protocol.ActionRequest{
		Action: "stop", ExpectedRevision: b.Revision,
	})
	decode[protocol.Operation](t, status, body, http.StatusAccepted)
	// Before node polls commands, delegated op is deferred; polling commands commits lifecycle stop.
	status, body = f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
	desired := decode[protocol.Desired](t, status, body, http.StatusOK)
	if !desired.SupportsListeningPorts {
		t.Fatal("control plane Desired did not advertise supports_listening_ports")
	}
	if !desired.SupportsRevocationEvents {
		t.Fatal("control plane Desired did not advertise supports_revocation_events")
	}
	if _, stillCached := f.s.listeningPorts[b.ID]; stillCached {
		t.Fatal("delegated stop lifecycle commit in /v1/nodes/self/commands did not clear listeningPorts cache")
	}

	// B5: Same-node lease rotation on a project-owned node invalidates and deletes cached ports.
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	leasedClient := pairClient(t, p, en)
	inst1 := protocol.NewID("agent")
	status, body = f.request(leasedClient, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: inst1})
	lease1 := decode[protocol.NodeLease](t, status, body, http.StatusOK)
	lnode := en.Node
	lnode.LastSeen = baseNow
	lnode.Capabilities = []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}
	if err := put(f.s.store.db, "node", lnode.ID, lnode); err != nil {
		t.Fatal(err)
	}
	leasedBox := spec(lnode.ID, "leased-ports-vm")
	leasedBox.ID, leasedBox.Owner, leasedBox.Project = protocol.NewID("sbx"), "alice", "poc"
	leasedBox.Generation, leasedBox.Revision = 1, 1
	leasedBox.Desired, leasedBox.Observed, leasedBox.Readiness, leasedBox.BootID = "running", "running", "ready", "boot-lease-1"
	if err := put(f.s.store.db, "sandbox", leasedBox.ID, leasedBox); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(leasedClient, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		InstanceID: inst1,
		LeaseEpoch: lease1.Epoch,
		Observations: []protocol.Observation{{
			SandboxID:  leasedBox.ID,
			Revision:   leasedBox.Revision,
			Generation: leasedBox.Generation,
			Runtime:    protocol.RuntimeState{ID: leasedBox.ID, State: "running", Ready: true, BootID: leasedBox.BootID},
			Workload:   &protocol.WorkloadObservation{ListeningPorts: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}}},
		}},
	})
	decode[protocol.ReportReceipt](t, status, body, http.StatusOK)
	if _, ok := f.s.listeningPorts[leasedBox.ID]; !ok {
		t.Fatal("leased node listening ports were not cached")
	}
	// Simulate same-node lease rotation after lease1 expires; read-time leaseEpoch check must also delete stale entries.
	f.s.now = func() time.Time { return lease1.ExpiresAt.Add(time.Second) }
	inst2 := protocol.NewID("agent")
	status, body = f.request(leasedClient, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: inst2})
	lease2 := decode[protocol.NodeLease](t, status, body, http.StatusOK)
	if lease2.Epoch <= lease1.Epoch {
		t.Fatalf("expected rotated lease epoch > %d, got %d", lease1.Epoch, lease2.Epoch)
	}
	if _, stillCached := f.s.listeningPorts[leasedBox.ID]; stillCached {
		t.Fatal("lease rotation did not clear cached listeningPorts")
	}
	// Inject a stale entry with old leaseEpoch and fresh observedAt to directly prove read-time leaseEpoch validation + deletion.
	f.s.listeningPorts[leasedBox.ID] = sandboxListeningPorts{
		bootID: leasedBox.BootID, nodeID: lnode.ID, leaseEpoch: lease1.Epoch,
		observedAt: f.s.now(), ports: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	catRotated := decode[protocol.Catalog](t, status, body, http.StatusOK)
	for _, sb := range catRotated.Sandboxes {
		if sb.ID == leasedBox.ID && len(sb.ListeningPorts) != 0 {
			t.Fatalf("stale leaseEpoch entry leaked ports on read: %+v", sb.ListeningPorts)
		}
	}
	if _, stillPresent := f.s.listeningPorts[leasedBox.ID]; stillPresent {
		t.Fatal("read-time leaseEpoch mismatch did not delete stale listeningPorts entry")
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

	// Step 1: Issue a SINGLE port-forward grant (port 3000, NO sibling unrenewed port)
	// and renew it at t0+4m so stored grant.IssuedAt moves to t0+4m.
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
	tRenew := t0.Add(4 * time.Minute)
	renewalTime(t, f, g3000, tRenew)
	st, body = requestRenewal(f, g3000)
	decode[protocol.SignedGrant](t, st, body, http.StatusOK)

	// Advance clock to t0 + 4m35s so report windows ending at t0+4m30s are not in the future.
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + 35*time.Second) }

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

	// Report 1: Source client peer covering cross-renewal window [t0+3m, t0+4m30s]
	// with ONLY the single renewed port-forward grant (no unrenewed sibling grant).
	sendReport("pf-single-renewed", peerClient, t0.Add(3*time.Minute), t0.Add(4*time.Minute+30*time.Second), 100, 250, http.StatusCreated)
	entry, found, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:pf-single-renewed:total")
	if err != nil || !found || entry.SandboxID != b.ID || entry.Delta != 350 {
		t.Fatalf("single renewed grant cross-renewal ledger mismatch: found=%v entry=%+v err=%v", found, entry, err)
	}

	// Step 2: Add a second port-forward grant (5173) on the SAME sandbox and verify target-node multi-port attribution.
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + 5*time.Second) }
	st, body = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 5173, SourcePeerKey: peerClient,
	})
	decode[protocol.Connection](t, st, body, http.StatusCreated)
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + 35*time.Second) }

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

func TestPortForwardDERPRevokedRenewedGrantOverlapConflict(t *testing.T) {
	// Exact A5 counterexample:
	// Same target node peer has sandboxes A and B both with valid port-forward grants from t0.
	// Grant B is renewed at t0+4m (moving stored IssuedAt -> t0+4m) and revoked at t0+4m01s.
	// At t0+4m02s a late DERP report arrives for [t0+3m50s, t0+3m59s].
	// Even though B is revoked and its stored IssuedAt > windowEnd, recovering B's original
	// audit IssuedAt=t0 proves A and B overlapped during [3m50s, 3m59s] -> MUST return 409
	// and write zero ledger entries.
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-secret-a5-0123456789"
	boxA, device := sharingSandbox(t, f)
	node, err := get[protocol.Node](f.s.store.db, "node", boxA.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	opB := f.create(node, "sbx-b-overlap", f.alice, "create-sbx-b")
	st, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results: []protocol.OperationResult{{
			OperationID: opB.ID, State: "succeeded",
			Runtime: protocol.RuntimeState{ID: opB.SandboxID, State: "running", Ready: true, BootID: "boot-b"},
		}},
	})
	decode[protocol.ReportReceipt](t, st, body, http.StatusOK)

	t0 := time.Now().UTC().Truncate(time.Millisecond)
	f.s.now = func() time.Time { return t0 }
	node.LastSeen = t0
	if err := put(f.s.store.db, "node", node.ID, node); err != nil {
		t.Fatal(err)
	}

	peerA := key.NewNode().Public().String()
	peerB := key.NewNode().Public().String()
	st, body = f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: boxA.ID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: peerA,
	})
	decode[protocol.Connection](t, st, body, http.StatusCreated)

	st, body = f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: opB.SandboxID, Action: "port-forward", TargetPort: 3001, SourcePeerKey: peerB,
	})
	connB := decode[protocol.Connection](t, st, body, http.StatusCreated)
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	grantB, err := authz.Verify(pub, connB.Grant, t0)
	if err != nil {
		t.Fatal(err)
	}

	// Renew grant B at t0 + 4m (update node LastSeen via renewalTime helper).
	tRenew := t0.Add(4 * time.Minute)
	renewalTime(t, f, grantB, tRenew)
	st, body = f.request(f.client, f.alice, "POST", "/v1/connections/"+grantB.ID+"/renew", "", map[string]string{"source_peer_key": grantB.SourcePeerKey})
	decode[protocol.SignedGrant](t, st, body, http.StatusOK)

	// Revoke grant B at t0 + 4m01s.
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + time.Second) }
	st, body = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "grant", "id": grantB.ID})
	decode[map[string]bool](t, st, body, http.StatusOK)

	// Late report arrives at t0 + 4m02s for target node peer covering [t0+3m50s, t0+3m59s].
	f.s.now = func() time.Time { return t0.Add(4*time.Minute + 2*time.Second) }
	rep := protocol.RelayUsageReport{
		ReportID:    "a5-late-revoked-renewed-overlap",
		RelayID:     "sbx-edge:test",
		PeerKey:     node.PeerKey,
		BytesUp:     400,
		BytesDown:   600,
		WindowStart: t0.Add(3*time.Minute + 50*time.Second),
		WindowEnd:   t0.Add(3*time.Minute + 59*time.Second),
	}
	st, raw := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", rep)
	apiErr := decode[protocol.APIError](t, st, raw, http.StatusConflict)
	if apiErr.Code != "relay_attribution" {
		t.Fatalf("expected error code relay_attribution, got %+v", apiErr)
	}
	if _, found, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:a5-late-revoked-renewed-overlap:total"); err != nil || found {
		t.Fatalf("conflicting late report must write zero ledger entries: found=%v err=%v", found, err)
	}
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

	// Deterministic A2 commit-at-timeout race: hold s.mu across timer.C expiry,
	// commit a new revocation while s.mu is held, then unlock. The timer branch
	// must deliver the full revocation payload instead of acknowledging the new
	// seq with an empty timeout response.
	peer2 := key.NewNode().Public().String()
	st, body = f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{
		SandboxID: b.ID, Action: "port-forward", TargetPort: 3001, SourcePeerKey: peer2,
	})
	conn2 := decode[protocol.Connection](t, st, body, http.StatusCreated)
	g2, err := authz.Verify(pub, conn2.Grant, f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	ch2 := make(chan res, 1)
	go func() {
		start := time.Now()
		s, raw := f.request(device, "", "GET", "/v1/nodes/self/events?after="+strconv.FormatUint(ev.Seq, 10)+"&timeout_ms=60", "", nil)
		ch2 <- res{s, raw, time.Since(start)}
	}()
	time.Sleep(20 * time.Millisecond)
	f.s.mu.Lock()
	time.Sleep(80 * time.Millisecond) // timer.C fires while s.mu is held
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.revokeGrant(tx, g2.ID)
	}); err != nil {
		f.s.mu.Unlock()
		t.Fatal(err)
	}
	f.s.mu.Unlock()
	got2 := <-ch2
	ev2 := decode[protocol.NodeEvents](t, got2.status, got2.body, http.StatusOK)
	if ev2.Seq <= ev.Seq || !slices.Contains(ev2.RevokedGrants, g2.ID) {
		t.Fatalf("commit racing with timeout dropped revocation payload: %+v", ev2)
	}
}

func TestControlNodeEventsIsolationLeaseRotationAndExpiredPruning(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	now := time.Now().UTC()
	var clockNano atomic.Int64
	clockNano.Store(now.UnixNano())
	f.s.now = func() time.Time { return time.Unix(0, clockNano.Load()).UTC() }

	// Project A ("poc"): two nodes (nodeA1 and nodeA2).
	nodeA1, devA1 := f.readyNode()
	nodeA2, devA2 := f.readyNode()

	// Project B ("other-proj"): separate project with its own nodeB.
	projB := addTenantProject(t, f, "other-proj", true)
	nodeB, devB := f.readyNode()
	nodeB.Project = projB.ID
	nodeB.OrgID = projB.OrgID
	if err := put(f.s.store.db, "node", nodeB.ID, nodeB); err != nil {
		t.Fatal(err)
	}

	// Populate: (1) live revoked grant on nodeA1, (2) live revoked grant on nodeA2,
	// (3) 50 expired historical revoked grants on nodeA1.
	gA1Live := protocol.Grant{
		ID: "grant-a1-live", Project: "poc", Actor: "alice", Action: "port-forward", TargetPort: 3000,
		TargetNodeID: nodeA1.ID, TargetSandboxID: "sbx-a1", TargetGeneration: 1,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(4 * time.Minute),
	}
	gA2Live := protocol.Grant{
		ID: "grant-a2-live", Project: "poc", Actor: "alice", Action: "port-forward", TargetPort: 3001,
		TargetNodeID: nodeA2.ID, TargetSandboxID: "sbx-a2", TargetGeneration: 1,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(4 * time.Minute),
	}
	if err := put(f.s.store.db, "grant", gA1Live.ID, gA1Live); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "grant", gA2Live.ID, gA2Live); err != nil {
		t.Fatal(err)
	}
	if err := f.s.tx(func(tx *storeTx) error {
		if err := sRevoke(f.s, tx, gA1Live.ID); err != nil {
			return err
		}
		if err := sRevoke(f.s, tx, gA2Live.ID); err != nil {
			return err
		}
		for i := 0; i < 50; i++ {
			exp := protocol.Grant{
				ID: fmt.Sprintf("grant-a1-expired-%02d", i), Project: "poc", Actor: "alice", Action: "port-forward", TargetPort: 3000,
				TargetNodeID: nodeA1.ID, TargetSandboxID: "sbx-a1", TargetGeneration: 1,
				IssuedAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(-time.Minute),
			}
			if err := put(tx, "grant", exp.ID, exp); err != nil {
				return err
			}
			if err := sRevoke(f.s, tx, exp.ID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. nodeA1 gets ONLY gA1Live (no expired grants, no nodeA2 grant) in both /events and /commands.
	st, raw := f.request(devA1, "", "GET", "/v1/nodes/self/events?after=0&timeout_ms=60", "", nil)
	evA1 := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if !slices.Equal(evA1.RevokedGrants, []string{gA1Live.ID}) {
		t.Fatalf("nodeA1 events leaked foreign or expired grants: %v", evA1.RevokedGrants)
	}
	st, raw = f.request(devA1, "", "GET", "/v1/nodes/self/commands", "", nil)
	desA1 := decode[protocol.Desired](t, st, raw, http.StatusOK)
	if !slices.Equal(desA1.RevokedGrants, []string{gA1Live.ID}) {
		t.Fatalf("nodeA1 commands leaked foreign or expired grants: %v", desA1.RevokedGrants)
	}

	// 2. nodeA2 gets ONLY gA2Live.
	st, raw = f.request(devA2, "", "GET", "/v1/nodes/self/events?after=0&timeout_ms=60", "", nil)
	evA2 := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if !slices.Equal(evA2.RevokedGrants, []string{gA2Live.ID}) {
		t.Fatalf("nodeA2 events mismatch: %v", evA2.RevokedGrants)
	}

	// 3. Project B nodeB receives ZERO Project A revocations in both /events and /commands.
	st, raw = f.request(devB, "", "GET", "/v1/nodes/self/events?after=0&timeout_ms=60", "", nil)
	evB := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if len(evB.RevokedGrants) != 0 {
		t.Fatalf("Project B nodeB received Project A revocations in events: %v", evB.RevokedGrants)
	}
	st, raw = f.request(devB, "", "GET", "/v1/nodes/self/commands", "", nil)
	desB := decode[protocol.Desired](t, st, raw, http.StatusOK)
	if len(desB.RevokedGrants) != 0 {
		t.Fatalf("Project B nodeB received Project A revocations in commands: %v", desB.RevokedGrants)
	}

	// 4. Empty timeout preserves after cursor (never advances un-delivered seq);
	//    stale high cursor (control restart seq < after) returns immediately with server seq.
	st, raw = f.request(devA1, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=%d&timeout_ms=60", evA1.Seq), "", nil)
	evTimeout := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if evTimeout.Seq != evA1.Seq || len(evTimeout.RevokedGrants) != 0 || evTimeout.StopStreams {
		t.Fatalf("unexpected empty timeout response: %+v", evTimeout)
	}
	restartStart := time.Now()
	st, raw = f.request(devA1, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=%d&timeout_ms=5000", evA1.Seq+100), "", nil)
	evRestart := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if time.Since(restartStart) > 500*time.Millisecond || evRestart.Seq != evA1.Seq {
		t.Fatalf("control restart seq reset stalled or wrong seq: dur=%v ev=%+v", time.Since(restartStart), evRestart)
	}

	// 5. Waiting node revoked mid-long-poll wakes immediately with minimal StopStreams: true and zero grant IDs.
	type eventRes struct {
		status int
		body   []byte
	}
	waitRevokeCh := make(chan eventRes, 1)
	go func() {
		s, b := f.request(devB, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=%d&timeout_ms=5000", evB.Seq), "", nil)
		waitRevokeCh <- eventRes{s, b}
	}()
	time.Sleep(40 * time.Millisecond)
	revStart := time.Now()
	tenantCall(t, f, f.alice, projB.ID, "POST", "/v1/revocations", map[string]string{"kind": "node", "id": nodeB.ID}, http.StatusOK)
	resB := <-waitRevokeCh
	evBStop := decode[protocol.NodeEvents](t, resB.status, resB.body, http.StatusOK)
	if time.Since(revStart) > 500*time.Millisecond || !evBStop.StopStreams || len(evBStop.RevokedGrants) != 0 || len(evBStop.RevokedLinks) != 0 {
		t.Fatalf("revoked waiting node did not get minimal StopStreams: dur=%v ev=%+v", time.Since(revStart), evBStop)
	}

	// 6. Waiting project-owned leased node whose lease rotates wakes immediately with StopStreams: true.
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	leasedDev := pairClient(t, p, en)
	inst1 := protocol.NewID("agent")
	st, raw = f.request(leasedDev, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: inst1})
	lease1 := decode[protocol.NodeLease](t, st, raw, http.StatusOK)
	st, raw = f.request(leasedDev, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=0&timeout_ms=60&instance_id=%s&lease_epoch=%d", inst1, lease1.Epoch), "", nil)
	baseLeaseEv := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)

	waitLeaseCh := make(chan eventRes, 1)
	go func() {
		s, b := f.request(leasedDev, "", "GET", fmt.Sprintf("/v1/nodes/self/events?after=%d&timeout_ms=5000&instance_id=%s&lease_epoch=%d", baseLeaseEv.Seq, inst1, lease1.Epoch), "", nil)
		waitLeaseCh <- eventRes{s, b}
	}()
	time.Sleep(40 * time.Millisecond)
	clockNano.Store(lease1.ExpiresAt.Add(time.Second).UnixNano())
	rotStart := time.Now()
	st, raw = f.request(leasedDev, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: protocol.NewID("agent")})
	decode[protocol.NodeLease](t, st, raw, http.StatusOK)
	resLease := <-waitLeaseCh
	evLeaseStop := decode[protocol.NodeEvents](t, resLease.status, resLease.body, http.StatusOK)
	if time.Since(rotStart) > 500*time.Millisecond || !evLeaseStop.StopStreams || len(evLeaseStop.RevokedGrants) != 0 {
		t.Fatalf("lease-rotated waiting node did not get minimal StopStreams: dur=%v ev=%+v", time.Since(rotStart), evLeaseStop)
	}
}

func sRevoke(s *Server, tx *storeTx, id string) error {
	return s.revokeGrant(tx, id)
}

type querySpy struct {
	inner   querier
	queries []string
}

func (q *querySpy) Exec(sqlText string, args ...any) (sql.Result, error) {
	return q.inner.Exec(sqlText, args...)
}
func (q *querySpy) Query(sqlText string, args ...any) (*sql.Rows, error) {
	q.queries = append(q.queries, sqlText)
	return q.inner.Query(sqlText, args...)
}
func (q *querySpy) QueryRow(sqlText string, args ...any) *sql.Row {
	q.queries = append(q.queries, sqlText)
	return q.inner.QueryRow(sqlText, args...)
}

func TestControlNodeRevokedGrantsAvoidsFullGrantTableScan(t *testing.T) {
	f := newFixture(t, "operator")
	node, dev := f.readyNode()
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }

	// Seed 1000 historical unrevoked grants in the objects table.
	if err := f.s.tx(func(tx *storeTx) error {
		for i := 0; i < 1000; i++ {
			g := protocol.Grant{
				ID: fmt.Sprintf("grant-hist-%04d", i), Project: "poc", Actor: "alice", Action: "port-forward",
				TargetPort: 3000, TargetNodeID: node.ID, TargetSandboxID: "sbx-hist", TargetGeneration: 1,
				IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(4 * time.Minute),
			}
			if err := put(tx, "grant", g.ID, g); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	nodeActor := actor{subject: node.ID, project: "poc", node: &node}

	// 1. With zero revoked-grant records, nodeRevokedGrants must execute ZERO grant queries.
	spy := &querySpy{inner: f.s.store.db}
	got, err := f.s.nodeRevokedGrants(spy, nodeActor, nil, map[string]protocol.Sandbox{})
	if err != nil || len(got) != 0 {
		t.Fatalf("expected empty revoked grants, got %v err=%v", got, err)
	}
	if len(spy.queries) != 0 {
		t.Fatalf("expected 0 grant queries when no revocations exist, got %d: %v", len(spy.queries), spy.queries)
	}

	// 2. Revoke only 2 grants (1 live on this node, 1 on another node):
	//    nodeRevokedGrants must execute a single PK-indexed IN(...) query touching only those 2 IDs.
	otherGrant := protocol.Grant{
		ID: "grant-other-node", Project: "poc", Actor: "alice", Action: "port-forward",
		TargetPort: 3000, TargetNodeID: "node-elsewhere", TargetSandboxID: "sbx-other", TargetGeneration: 1,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(4 * time.Minute),
	}
	if err := f.s.tx(func(tx *storeTx) error {
		if err := put(tx, "grant", otherGrant.ID, otherGrant); err != nil {
			return err
		}
		if err := f.s.revokeGrant(tx, "grant-hist-0042"); err != nil {
			return err
		}
		return f.s.revokeGrant(tx, otherGrant.ID)
	}); err != nil {
		t.Fatal(err)
	}

	objects, err := listKinds(f.s.store.db, "revoked-grant")
	if err != nil {
		t.Fatal(err)
	}
	spy2 := &querySpy{inner: f.s.store.db}
	got2, err := f.s.nodeRevokedGrants(spy2, nodeActor, objects, map[string]protocol.Sandbox{})
	if err != nil || !slices.Equal(got2, []string{"grant-hist-0042"}) {
		t.Fatalf("unexpected scoped revoked grants: %v err=%v", got2, err)
	}
	if len(spy2.queries) != 1 || !strings.Contains(spy2.queries[0], "kind='grant' AND id IN (") {
		t.Fatalf("expected 1 targeted IN(...) grant lookup, got %v", spy2.queries)
	}

	// Verify both HTTP endpoints (/commands and /events) agree with the targeted projection.
	st, raw := f.request(dev, "", "GET", "/v1/nodes/self/commands", "", nil)
	des := decode[protocol.Desired](t, st, raw, http.StatusOK)
	if !slices.Equal(des.RevokedGrants, []string{"grant-hist-0042"}) {
		t.Fatalf("commands revoked grants mismatch: %v", des.RevokedGrants)
	}
	st, raw = f.request(dev, "", "GET", "/v1/nodes/self/events?after=0&timeout_ms=60", "", nil)
	ev := decode[protocol.NodeEvents](t, st, raw, http.StatusOK)
	if !slices.Equal(ev.RevokedGrants, []string{"grant-hist-0042"}) {
		t.Fatalf("events revoked grants mismatch: %v", ev.RevokedGrants)
	}
}
