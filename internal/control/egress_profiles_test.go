package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"path/filepath"
	"tailscale.com/types/key"
	"testing"
	"time"
)

func TestEgressDefaultChoiceAndLegacyRestart(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	b := spec(n.ID, "legacy")
	for _, p := range []*protocol.NetworkPolicy{nil, {}, {EgressMode: protocol.EgressModeHost}} {
		b.NetworkPolicy = p
		status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "", b)
		if status != 400 || !bytes.Contains(raw, []byte("egress_choice_required")) {
			t.Fatal("missing explicit choice accepted", status)
		}
	}
	b.NetworkPolicy = nil
	b.FromSnapshotID = "snap-clone"
	if status, _ := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "clone-key", b); status != 400 {
		t.Fatal("implicit restore")
	}
	b.FromSnapshotID = ""
	f.s.cfg.EgressChoice = "warn"
	status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "legacy-key", b)
	op := decode[protocol.Operation](t, status, raw, 202)
	f.s.cfg.EgressChoice = "enforce"
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "legacy-key", b)
	if replay := decode[protocol.Operation](t, status, raw, 202); replay.ID != op.ID {
		t.Fatal("legacy receipt changed")
	}
	for i, state := range []string{"running", "stopped"} {
		status, raw = f.request(c, "", "POST", "/v1/nodes/self/reports", "", resultFor(op, protocol.RuntimeState{ID: op.SandboxID, State: state, Ready: i == 0, BootID: "boot-one"}))
		decode[protocol.ReportReceipt](t, status, raw, 200)
		action := []string{"stop", "start"}[i]
		status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", action+"-key", protocol.ActionRequest{ExpectedRevision: int64(i + 1), Action: action})
		op = decode[protocol.Operation](t, status, raw, 202)
	}
	stored, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || stored.NetworkPolicy != nil || stored.Generation != 2 {
		t.Fatal("legacy policy mutated")
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/egress/set", "", map[string]any{"sandbox_id": stored.ID, "revision": stored.Revision, "creator": "laptop"})
	if status != 409 {
		t.Fatal("online migration allowed")
	}
}
func TestEgressRelayMaterialBoundToGrant(t *testing.T) {
	f, _ := newSnapshotFixture(t, "operator", 8, 1024)
	n, compute := f.readyNode()
	workloadNode(t, f, n, compute)
	relay, device, _ := f.enroll(f.enrollment(60))
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	f.s.cfg.ManagedRelays = []string{relay.ID}
	db := f.s.store.db
	secret := []byte("https://u:synthetic@proxy.example:443")
	status, raw := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "profile-retry", egress.ProfileRequest{URL: secret})
	p := decode[egress.Profile](t, status, raw, 201)
	status, raw = f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "profile-retry", egress.ProfileRequest{URL: secret})
	if again := decode[egress.Profile](t, status, raw, 200); again != p {
		t.Fatal("profile retry changed")
	}
	if status, _ := f.request(f.client, f.alice, "POST", "/v1/egress/profiles", "profile-retry", egress.ProfileRequest{URL: []byte("https://other.example:443")}); status != 409 {
		t.Fatal("profile replacement was not refused", status)
	}
	record, err := get[sealedProfile](db, "egress-profile", p.ID)
	if err != nil || record.Owner != "alice" || len(record.Sealed) == 0 {
		t.Fatal("missing sealed profile")
	}
	data, _ := json.Marshal(record)
	if bytes.Contains(append(data, raw...), []byte("synthetic")) || bytes.Contains(record.Sealed, secret) {
		t.Fatal("exposed secret")
	}
	relay.OwnerKind = "project"
	relay.Owner = relay.Project
	if err := put(db, "node", relay.ID, relay); err != nil {
		t.Fatal(err)
	}
	isolateEgressRelay()
	ctx := t.Context()
	region, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer region.Close()
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	srv, err := transport.NewServer(ctx, transport.Config{NodeID: relay.ID, KeyPath: filepath.Join(t.TempDir(), "peer"), Region: region.Region, GrantPublicKey: pub, Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
		return protocol.Sandbox{}, protocol.Service{}, egressDenied()
	}, Authorize: func(context.Context, protocol.Grant) error { return egressDenied() }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	status, raw = f.request(device, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: "relay-process"})
	decode[protocol.NodeLease](t, status, raw, 200)
	proof := "?instance_id=relay-process&lease_epoch=1"
	reg := egress.Registration{NodeID: relay.ID, InstanceID: "relay-process", Name: "Project Relay", Role: protocol.NodeRoleEgressOnly, ProxyKind: "managed", PeerKey: srv.PeerKey(), Address: srv.Address(), Features: []string{"proxy_public_web"}}
	status, raw = f.request(device, "", "POST", "/v1/egress/nodes"+proof, "", reg)
	if node := decode[egress.NodeStatus](t, status, raw, 200); node.Status.Mode != protocol.EgressModeRelay {
		t.Fatal("wrong mode")
	}
	n, err = get[protocol.Node](db, "node", n.ID)
	if err != nil {
		t.Fatal(err)
	}
	n.PeerKey = key.NewNode().Public().String()
	n.Address = "transport"
	n.LastSeen = now
	if err := put(db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	b := spec(n.ID, "relay-box")
	b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeRelay, EgressNodeID: relay.ID, EgressProfileID: p.ID, ProxyPublicWeb: true}
	if status, _ := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "other-profile", b); status != 403 {
		t.Fatal("cross-owner profile accepted", status)
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "managed-create", b)
	op := decode[protocol.Operation](t, status, raw, 202)
	b.ID = op.SandboxID
	status, raw = f.request(compute, "", "POST", "/v1/egress/grants", "", egress.GrantRequest{NodeID: relay.ID, SandboxID: b.ID, Generation: 1, SourcePeerKey: n.PeerKey})
	conn := decode[protocol.Connection](t, status, raw, 201)
	g, err := authz.Verify(pub, conn.Grant, now)
	if err != nil {
		t.Fatal(err)
	}
	relay, err = get[protocol.Node](db, "node", relay.ID)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := f.s.currentNodeLease(relay.ID)
	if err != nil {
		t.Fatal(err)
	}
	different := g
	different.TargetLeaseEpoch = lease.Epoch + 1
	if ok, err := f.s.relayNodeAllowed(relay, relayTargetEpoch(different)); err != nil || !ok {
		t.Fatal("daemon epoch compared to node lease", err)
	}
	different.Action = "exec"
	if ok, err := f.s.relayNodeAllowed(relay, relayTargetEpoch(different)); err != nil || ok {
		t.Fatal("ignored exec lease", err)
	}
	req := egress.CheckRequest{NodeID: relay.ID, GrantID: g.ID, SandboxID: b.ID}
	path := "/v1/egress/profiles/material?instance_id=relay-process&lease_epoch=1"
	if status, _ := f.request(compute, "", "POST", path, "", req); status != 403 {
		t.Fatal("compute received secret")
	}
	if status, _ := f.request(f.client, f.alice, "POST", path, "", req); status != 403 {
		t.Fatal("user received secret")
	}
	if status, _ := f.request(device, "", "POST", "/v1/egress/profiles/material", "", req); status != 403 {
		t.Fatal("missing lease accepted")
	}
	status, raw = f.request(device, "", "POST", path, "", req)
	if status != 200 {
		t.Fatal("material rejected", status)
	}
	var result egress.ProfileRequest
	if json.Unmarshal(raw, &result) != nil || !bytes.Equal(result.URL, secret) {
		t.Fatal("wrong profile")
	}
	if err := put(db, "revoked-grant", g.ID, "revoked"); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.request(device, "", "POST", path, "", req); status != 403 {
		t.Fatal("revoked grant accepted")
	}
}

func TestEgressOwnerExceptionAndStoppedMigration(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	f.s.cfg.AllowNodePublicEgressProjects = []string{n.Project}
	b := spec(n.ID, "host")
	b.NetworkPolicy.EgressMode = protocol.EgressModeHost
	for _, tc := range []struct {
		actor string
		want  int
	}{{f.bob, 400}, {f.alice, 409}} {
		status, _ := f.request(f.client, tc.actor, "POST", "/v1/sandboxes", "host-request", b)
		if status != tc.want {
			t.Fatal("host gate", status)
		}
	}
	workloadNode(t, f, n, c)
	db := f.s.store.db
	current, err := get[protocol.Node](db, "node", n.ID)
	if err != nil {
		t.Fatal(err)
	}
	current.Status.EgressModes = append(current.Status.EgressModes, protocol.EgressModeHost)
	if err = put(db, "node", n.ID, current); err != nil {
		t.Fatal(err)
	}
	status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", "host-request", b)
	decode[protocol.Operation](t, status, raw, 202)
	b.NetworkPolicy = nil
	b.ID = "sbx-legacy"
	b.Project = n.Project
	b.Owner = "alice"
	b.Observed = "stopped"
	b.Desired = "stopped"
	b.Generation = 4
	b.Revision = 7
	if err = put(db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	exit := protocol.Node{ID: "offline-laptop", Role: protocol.NodeRoleEgressOnly, Owner: b.Owner, Project: b.Project, ComputeQuota: new(int)}
	if err = put(db, "node", exit.ID, exit); err != nil {
		t.Fatal(err)
	}
	if err = put(db, "egress-session", exit.ID, daemonLease{Features: []string{"proxy_public_web"}}); err != nil {
		t.Fatal(err)
	}
	// The same request must be refused for a stopped locality-only sandbox,
	// even though the legacy migration below is otherwise valid.
	locked := b
	locked.ID = "sbx-locked"
	locked.WorkDiskID = "work-locked"
	p := protocol.LocalityProfile{ID: "locked", Project: b.Project, Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	locked.Runtime = "linux-firecracker"
	locked.NetworkPolicy = &protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, EgressProfileID: p.EgressProfileID, EgressNodeID: p.EgressNodeID, ProxyPublicWeb: true}
	if locked.VolumeID != "" || locked.Capsule != nil || locked.Validate() != nil {
		t.Fatal("invalid locality fixture")
	}
	if err = put(db, "sandbox", locked.ID, locked); err != nil {
		t.Fatal(err)
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/egress/set", "", map[string]any{"sandbox_id": locked.ID, "revision": locked.Revision, "creator": exit.ID})
	after, err := get[protocol.Sandbox](db, "sandbox", locked.ID)
	if status != 403 || err != nil || after.Revision != locked.Revision || after.Generation != locked.Generation || after.NetworkPolicy == nil || after.NetworkPolicy.Locality == nil || *after.NetworkPolicy.Locality != p {
		t.Fatal("locality downgrade", status, err)
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/egress/set", "", map[string]any{"sandbox_id": b.ID, "revision": b.Revision, "creator": exit.ID})
	decode[map[string]bool](t, status, raw, 200)
	updated, err := get[protocol.Sandbox](db, "sandbox", b.ID)
	if err != nil || updated.Generation != 5 || updated.Revision != 8 || updated.Desired != "stopped" || updated.NetworkPolicy == nil || updated.NetworkPolicy.EgressNodeID != exit.ID || !updated.NetworkPolicy.ProxyPublicWeb {
		t.Fatal("incorrect migration")
	}
}

func TestEgressTopologyModes(t *testing.T) {
	n := &protocol.NodeCapabilities{TotalVCPU: 1, TotalMemoryMiB: 256, NUMANodes: 1, EgressModes: []protocol.EgressMode{"creator", "relay", "disabled", "host"}}
	if err := validateTopology(n); err != nil {
		t.Fatal(err)
	}
	for _, m := range [][]protocol.EgressMode{{"creator", "creator"}, {"random"}, {"host", "relay", "creator", "disabled", "host"}} {
		n.EgressModes = m
		if validateTopology(n) == nil {
			t.Fatal(m)
		}
	}
}
