package control

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func TestRelayStatusAndAdminAuthorizationAndRedaction(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	n.Address = "tailcat://secret-node-address?psk=supersecretpsk"
	n.PeerKey = key.NewNode().Public().String()
	n.LastSeen = f.s.now()
	n.Status = &protocol.NodeStatus{
		TransportPath: &protocol.TransportPathStatus{
			Kind:           protocol.TransportPathDERPRelay,
			STUNEnabled:    true,
			DERPRegionID:   901,
			FallbackReason: "unlisted_secret_code_123",
			RTTMillis:      28,
			ObservedAt:     f.s.now().UTC(),
		},
	}
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	// Seed a second local node with NO reported TransportPath to verify
	// observed_state="unreported".
	unreportedNode := protocol.Node{
		ID:       "node-unreported",
		Name:     "unreported",
		Project:  f.cfg.Project,
		Owner:    "alice",
		Address:  "tailcat://unreported-secret",
		PeerKey:  key.NewNode().Public().String(),
		LastSeen: f.s.now(),
	}
	if err := put(f.s.store.db, "node", unreportedNode.ID, unreportedNode); err != nil {
		t.Fatal(err)
	}
	// Seed a foreign-project node and grant that must never be visible.
	foreignNode := protocol.Node{
		ID:       "node-foreign",
		Name:     "foreign",
		Project:  "other-project",
		Address:  "tailcat://foreign-secret",
		PeerKey:  key.NewNode().Public().String(),
		LastSeen: f.s.now(),
		Status: &protocol.NodeStatus{
			TransportPath: &protocol.TransportPathStatus{Kind: protocol.TransportPathP2PDirect, STUNEnabled: true, DERPRegionID: 901},
		},
	}
	if err := put(f.s.store.db, "node", foreignNode.ID, foreignNode); err != nil {
		t.Fatal(err)
	}
	activeGrant := protocol.Grant{
		ID:        "grant-local",
		Actor:     "alice",
		Project:   f.cfg.Project,
		IssuedAt:  f.s.now().Add(-time.Second),
		ExpiresAt: f.s.now().Add(time.Minute),
	}
	foreignGrant := protocol.Grant{
		ID:        "grant-foreign",
		Actor:     "eve",
		Project:   "other-project",
		IssuedAt:  f.s.now().Add(-time.Second),
		ExpiresAt: f.s.now().Add(time.Minute),
	}
	for _, g := range []protocol.Grant{activeGrant, foreignGrant} {
		if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
			t.Fatal(err)
		}
	}

	// Both owner (alice) and operator (bob) can read sanitized /v1/relay/status.
	// Default desired_policy must report stun_enabled=false (matching m1-contracts).
	for name, tok := range map[string]string{"owner": f.alice, "operator": f.bob} {
		status, body := f.request(f.client, tok, "GET", "/v1/relay/status", "", nil)
		got := decode[relayStatusSummary](t, status, body, http.StatusOK)
		if got.Project != f.cfg.Project || got.DesiredPolicy.STUNEnabled || got.DesiredPolicy.ForceDERPRelay || got.DesiredPolicy.Configured {
			t.Fatalf("%s unexpected desired_policy: %+v", name, got.DesiredPolicy)
		}
		if got.Counts.Total != 2 || got.Counts.Online != 2 || got.Counts.Reported != 1 || got.Counts.Unreported != 1 || got.Counts.DERPRelay != 1 || got.Counts.P2PDirect != 0 || got.Counts.Unknown != 1 {
			t.Fatalf("%s unexpected counts: %+v", name, got.Counts)
		}
		byID := map[string]relayNodePathSummary{}
		for _, node := range got.ObservedNodes {
			byID[node.NodeID] = node
		}
		repNode, ok := byID[n.ID]
		if !ok || repNode.ObservedState != relayObservedStateReported || repNode.TransportPath == nil || repNode.TransportPath.FallbackReason != "stun_failed" {
			t.Fatalf("%s unexpected reported node (unlisted fallback must be allowlist-sanitized): %+v", name, repNode)
		}
		unrepNode, ok := byID[unreportedNode.ID]
		if !ok || unrepNode.ObservedState != relayObservedStateUnreported || unrepNode.TransportPath != nil {
			t.Fatalf("%s unexpected unreported node: %+v", name, unrepNode)
		}
		for _, secret := range [][]byte{[]byte("tailcat://"), []byte("supersecretpsk"), []byte(n.PeerKey), []byte("node-foreign"), []byte("foreign-secret"), []byte("unlisted_secret_code_123")} {
			if bytes.Contains(body, secret) {
				t.Fatalf("%s status response leaked %q: %s", name, secret, body)
			}
		}
	}

	// Unauthenticated and device identities cannot access /v1/relay/status.
	if status, _ := f.request(f.client, "", "GET", "/v1/relay/status", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status: %d", status)
	}
	if status, _ := f.request(device, "", "GET", "/v1/relay/status", "", nil); status != http.StatusForbidden {
		t.Fatalf("device status: %d", status)
	}

	// Bare /v1/relay-admin remains 404.
	if status, _ := f.request(f.client, f.alice, "GET", "/v1/relay-admin", "", nil); status != http.StatusNotFound {
		t.Fatalf("bare /v1/relay-admin status: %d", status)
	}

	// Operator (non-owner) is forbidden from /v1/relay-admin/* routes.
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/v1/relay-admin/status", nil},
		{"GET", "/v1/relay-admin/policy", nil},
		{"POST", "/v1/relay-admin/policy", map[string]bool{"force_derp_relay": true}},
	} {
		if status, body := f.request(f.client, f.bob, tc.method, tc.path, "", tc.body); status != http.StatusForbidden {
			t.Fatalf("operator allowed on %s %s: %d %s", tc.method, tc.path, status, body)
		}
	}

	// Owner reads admin status (counts only project grants, strictly redacted).
	status, body := f.request(f.client, f.alice, "GET", "/v1/relay-admin/status", "", nil)
	adminStatus := decode[relayAdminStatus](t, status, body, http.StatusOK)
	if adminStatus.ActiveGrants != 1 || adminStatus.Counts.Total != 2 {
		t.Fatalf("unexpected admin status: %+v", adminStatus)
	}
	if bytes.Contains(body, []byte(n.PeerKey)) || bytes.Contains(body, []byte("supersecretpsk")) {
		t.Fatalf("admin status leaked transport secrets: %s", body)
	}

	// Owner rejects contradictory, empty, or unknown-field policy updates.
	for _, bad := range []any{
		map[string]any{},
		map[string]any{"stun_enabled": true, "force_derp_relay": true},
		map[string]any{"stun_enabled": false, "unexpected": true},
	} {
		if status, _ := f.request(f.client, f.alice, "POST", "/v1/relay-admin/policy", "", bad); status != http.StatusBadRequest {
			t.Fatalf("bad policy accepted %v: %d", bad, status)
		}
	}

	// Owner explicitly enables desired STUN, then switches to force_derp_relay.
	status, body = f.request(f.client, f.alice, "POST", "/v1/relay-admin/policy", "", map[string]bool{"stun_enabled": true})
	polEnabled := decode[relayPolicy](t, status, body, http.StatusOK)
	if !polEnabled.STUNEnabled || polEnabled.ForceDERPRelay || !polEnabled.Configured {
		t.Fatalf("unexpected enabled policy: %+v", polEnabled)
	}

	revBefore, err := policyRevision(f.s.store.db)
	if err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/relay-admin/policy", "", map[string]bool{"force_derp_relay": true})
	pol := decode[relayPolicy](t, status, body, http.StatusOK)
	if !pol.ForceDERPRelay || pol.STUNEnabled || !pol.Configured || pol.UpdatedBy != "alice" {
		t.Fatalf("unexpected updated policy: %+v", pol)
	}
	revAfter, err := policyRevision(f.s.store.db)
	if err != nil || revAfter != revBefore+1 {
		t.Fatalf("policy revision did not advance: before=%d after=%d err=%v", revBefore, revAfter, err)
	}

	status, body = f.request(f.client, f.alice, "GET", "/v1/relay-admin/policy", "", nil)
	polRead := decode[relayPolicy](t, status, body, http.StatusOK)
	if !polRead.ForceDERPRelay || polRead.STUNEnabled || !polRead.Configured {
		t.Fatalf("policy did not persist: %+v", polRead)
	}

	// Relay admission remains strictly fail-closed for forged/unknown peer keys.
	relayDecision(t, f, key.NewNode().Public().String(), false)
}

func TestRelayStatusViewerAndMultiProjectIsolation(t *testing.T) {
	f := newFixture(t, "viewer")
	if status, _ := f.request(f.client, f.bob, "GET", "/v1/relay/status", "", nil); status != http.StatusOK {
		t.Fatalf("viewer denied read on /v1/relay/status: %d", status)
	}
	if status, _ := f.request(f.client, f.bob, "GET", "/v1/relay-admin/policy", "", nil); status != http.StatusForbidden {
		t.Fatalf("viewer allowed on /v1/relay-admin/policy: %d", status)
	}
	if status, _ := f.request(f.client, f.alice, "POST", "/v1/relay/status", "", nil); status != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/relay/status status: %d", status)
	}

	n, _ := f.readyNode()
	n.Project = "poc"
	n.LastSeen = f.s.now()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	f.s.tenant = twoProjects{f.s.tenant}
	status, body := f.request(f.client, f.bob, "GET", "/v1/relay/status", "", nil)
	got := decode[relayStatusSummary](t, status, body, http.StatusOK)
	if got.Project != "secondary" || got.Counts.Total != 0 || len(got.ObservedNodes) != 0 {
		t.Fatalf("secondary project saw poc node: %+v", got)
	}
}
