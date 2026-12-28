package control

import (
	"crypto/ed25519"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"
)

func publicSSH(t *testing.T, seed byte) string {
	t.Helper()
	k, e := ssh.NewPublicKey(ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(seed), 32))).Public())
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

type sshFixture struct {
	*fixture
	device *http.Client
	b      protocol.Sandbox
	path   string
	ack    protocol.SSHSyncRequest
	g      protocol.Grant
	check  protocol.SSHCheck
	keyID  string
}

func (x *sshFixture) sync(t *testing.T, want int) protocol.SSHSyncReply {
	t.Helper()
	status, body := x.request(x.device, "", "POST", "/v1/nodes/self/ssh-sync", "", x.ack)
	if status != want {
		t.Fatalf("sync: %d %s", status, body)
	}
	if want != 200 {
		return protocol.SSHSyncReply{}
	}
	return decode[protocol.SSHSyncReply](t, status, body, 200)
}

func (x *sshFixture) confirm(t *testing.T, want bool) {
	t.Helper()
	req := protocol.SSHConfirmRequest{Nonce: protocol.NewID("nonce"), Sessions: []protocol.SSHCheck{x.check}}
	status, body := x.request(x.device, "", "POST", "/v1/nodes/self/ssh-confirm", "", req)
	reply := decode[protocol.SSHConfirmReply](t, status, body, 200)
	p, ok := reply.Allowed[x.check.SessionID]
	if ok != want || reply.Nonce != req.Nonce || ok && (p.Projection.Revision != 1 || len(p.Projection.Keys) != 0 || p.Projection.Slot != x.ack.Applied[0].Slot) {
		t.Fatalf("confirm expected %t: %s", want, body)
	}
}

func issuedSSH(t *testing.T) *sshFixture {
	t.Helper()
	f := newFixture(t, "operator")
	b, d := sharingSandbox(t, f)
	setShare(t, f, b.ID, "use")
	now := time.Now().UTC().Truncate(time.Millisecond)
	renewalTime(t, f, protocol.Grant{TargetNodeID: b.NodeID}, now)
	x := &sshFixture{fixture: f, b: b, device: d, path: "/v1/sandboxes/" + b.ID + "/ssh/"}
	pub := publicSSH(t, 1)
	req := protocol.SSHAdd{Keys: []string{pub + " comment", pub}}
	for range 2 {
		st, body := f.request(f.client, f.bob, "POST", x.path+"keys", "", req)
		list := decode[protocol.SSHKeyList](t, st, body, 202)
		if len(list.Keys) != 1 || list.Revision != 1 || list.Keys[0].Subject != "bob" || strings.Contains(string(body), pub) {
			t.Fatal(string(body))
		}
		x.keyID = list.Keys[0].ID
	}
	x.ack = protocol.SSHSyncRequest{SandboxID: b.ID, BootID: b.BootID, Generation: b.Generation, HostPublicKey: publicSSH(t, 2)}
	reply := x.sync(t, 200)
	if len(reply.Desired) != 1 || len(reply.Desired[0].Keys) != 1 || reply.Desired[0].Keys[0] != pub {
		t.Fatal(reply)
	}
	p := reply.Desired[0]
	p.Keys = nil
	x.ack.Applied = []protocol.SSHProjection{p}
	cr := protocol.ConnectionRequest{SandboxID: b.ID, SourcePeerKey: key.NewNode().Public().String(), Action: protocol.ActionSSHTunnel}
	status, _ := f.request(f.client, f.bob, "POST", "/v1/connections", "", cr)
	if status != 409 {
		t.Fatalf("allowed unapplied key: %d", status)
	}
	if len(x.sync(t, 200).Desired) != 0 {
		t.Fatal("unnecessary reapply")
	}
	st, body := f.request(f.client, f.bob, "POST", "/v1/connections", "", cr)
	conn := decode[protocol.Connection](t, st, body, 201)
	g, err := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, now)
	if err != nil || conn.SSH == nil || !matchesSSH(g, conn.SSH, conn.SSH.NodePeerKey) {
		t.Fatalf("bad grant: %v %s", err, body)
	}
	x.g = g
	x.check = protocol.SSHCheck{GrantID: g.ID, StreamID: "stream-one", SessionID: "session-one", Open: true}
	x.confirm(t, true)
	x.check.Open = false
	return x
}

func TestSSHControlLifecycle(t *testing.T) {
	x := issuedSSH(t)
	x.confirm(t, true)
	x.check.Open = true
	x.confirm(t, false)
	x.check.SessionID = "session-replay"
	x.confirm(t, false)
	x.check.Open = false
	x.confirm(t, false)
	x.check.SessionID = "session-one"
	for _, tc := range []struct {
		path   string
		req    any
		status int
	}{
		{x.path + "keys", map[string]any{"keys": []string{publicSSH(t, 3)}, "subject": "alice"}, 400},
		{x.path + "keys", protocol.SSHAdd{Keys: []string{"restrict " + publicSSH(t, 3)}}, 400},
		{"/v1/connections", protocol.ConnectionRequest{SandboxID: x.b.ID, Action: protocol.ActionSSHTunnel, SourcePeerKey: x.g.SourcePeerKey, SSHProfile: "ide"}, 400},
		{"/v1/connections", protocol.ConnectionRequest{SandboxID: x.b.ID, Action: protocol.ActionSSHTunnel, SourcePeerKey: x.g.SourcePeerKey, TargetPort: 22}, 400},
	} {
		st, body := x.request(x.client, x.bob, "POST", tc.path, "", tc.req)
		if st != tc.status {
			t.Fatalf("validation: %d %s", st, body)
		}
	}
	st, _ := x.request(x.client, x.bob, "GET", x.path+"keys?scope=all", "", nil)
	if st != 403 {
		t.Fatal(st)
	}
	st, body := x.request(x.client, x.alice, "GET", x.path+"keys?scope=all", "", nil)
	list := decode[protocol.SSHKeyList](t, st, body, 200)
	if len(list.Keys) != 1 || list.Keys[0].PublicKey != "" || list.Keys[0].ID != x.keyID {
		t.Fatal(list)
	}
	_, old, _ := protocol.CanonicalSSHKey(x.ack.HostPublicKey)
	x.ack.HostPublicKey = publicSSH(t, 4)
	_, next, _ := protocol.CanonicalSSHKey(x.ack.HostPublicKey)
	x.sync(t, 409)
	x.confirm(t, false)
	x.ack.HostPublicKey = publicSSH(t, 2)
	x.sync(t, 409)
	x.ack.HostPublicKey = publicSSH(t, 4)
	x.sync(t, 409)
	for _, tc := range []struct {
		who, from string
		status    int
	}{{x.bob, old, 403}, {x.alice, next, 409}, {x.alice, old, 200}} {
		st, body = x.request(x.client, tc.who, "POST", x.path+"host-pin/rotate", "", protocol.SSHRotate{Old: tc.from, New: next})
		if st != tc.status {
			t.Fatalf("rotation: %d %s", st, body)
		}
	}
	x.sync(t, 200)
	st, body = x.request(x.client, x.bob, "GET", x.path+"info", "", nil)
	b := decode[protocol.SSHBinding](t, st, body, 200)
	if b.PinRevision != 2 || b.HostKeySHA256 != next {
		t.Fatal(b)
	}
	x.confirm(t, false)
}

func TestSSHRevoke(t *testing.T) {
	for _, how := range []string{"share", "member", "delete", "remove"} {
		t.Run(how, func(t *testing.T) {
			x := issuedSSH(t)
			switch how {
			case "share":
				setShare(t, x.fixture, x.b.ID, "view")
			case "member":
				st, body := x.request(x.client, x.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
				decode[map[string]bool](t, st, body, 200)
			case "delete":
				if e := x.s.tx(func(tx *storeTx) error { return x.s.lifecycleEffects(tx, x.b, "delete-compute") }); e != nil {
					t.Fatal(e)
				}
			case "remove":
				st, body := x.request(x.client, x.alice, "POST", x.path+"keys/remove", "", protocol.SSHRemove{KeyID: x.keyID})
				decode[protocol.SSHKeyList](t, st, body, 202)
			}
			if how != "remove" {
				if _, ok := x.s.sshReports[x.b.ID]; ok {
					t.Fatal("retained obsolete SSH report")
				}
			}
			x.confirm(t, false)
			relayDecision(t, x.fixture, x.g.SourcePeerKey, false)
			sets, e := readSSHKeys(x.s.store.db, x.b)
			v := sets.Subjects["bob"]
			if e != nil || !v.Disabled || len(v.Keys) != 0 || v.Revision != 2 {
				t.Fatalf("missing tombstone: %v %+v", e, v)
			}
			if _, e = get[string](x.s.store.db, "revoked-grant", x.g.ID); e != nil {
				t.Fatal(e)
			}
			reply := x.sync(t, 200)
			if len(reply.Desired) != 1 || len(reply.Desired[0].Keys) != 0 || reply.Desired[0].Revision != 2 {
				t.Fatal("missing purge")
			}
			if how == "share" {
				setShare(t, x.fixture, x.b.ID, "use")
				st, _ := x.request(x.client, x.bob, "GET", x.path+"info", "", nil)
				if st != 409 {
					t.Fatal("old slot resurrected")
				}
			}
		})
	}
}

func TestSSHRelayAcrossRenewal(t *testing.T) {
	x := issuedSSH(t)
	x.s.cfg.RelayReportSecret = "relay-secret-ssh-0123456789"
	relayDecision(t, x.fixture, x.g.SourcePeerKey, true)
	t0 := x.g.IssuedAt
	renewalTime(t, x.fixture, x.g, t0.Add(4*time.Minute))
	x.sync(t, 200)
	st, body := requestRenewal(x.fixture, x.g)
	decode[protocol.SignedGrant](t, st, body, 200)
	x.confirm(t, true)
	x.s.now = func() time.Time { return t0.Add(275 * time.Second) }
	rep := protocol.RelayUsageReport{ReportID: "ssh-cross-renew", RelayID: "sbx-edge:test", PeerKey: x.g.SourcePeerKey, BytesUp: 100, BytesDown: 250, WindowStart: t0.Add(3 * time.Minute), WindowEnd: t0.Add(270 * time.Second)}
	for i := range 2 {
		st, body = x.request(x.client, x.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", rep)
		if st != 201 && !(i == 1 && st == 200) {
			t.Fatalf("relay: %d %s", st, body)
		}
	}
	entry, found, err := getLedgerEntryByIdemKey(x.s.store.db, "relay:ssh-cross-renew:total")
	if err != nil || !found || entry.SandboxID != x.b.ID || entry.Delta != 350 {
		t.Fatalf("unexpected relay charge: %+v %v", entry, err)
	}
}

func TestSSHRestoreRetiresSessions(t *testing.T) {
	x := issuedSSH(t)
	dump, e := readDump(x.s.store.db)
	if e != nil {
		t.Fatal(e)
	}
	if e = retireDumpSSH(&dump); e != nil {
		t.Fatal(e)
	}
	revocations := 0
	for _, row := range dump.Objects {
		if row.Kind == "ssh-use" {
			t.Fatal("live session survived backup")
		}
		if row.Kind == "revoked-grant" && row.ID == x.g.ID {
			revocations++
		}
	}
	if revocations != 1 {
		t.Fatal("restorable SSH grant")
	}
	x.confirm(t, true)
}

func TestSSHStoredAuthority(t *testing.T) {
	for _, change := range []string{"downgrade", "owner", "project"} {
		t.Run(change, func(t *testing.T) {
			x := issuedSSH(t)
			b := x.b
			if e := x.s.tx(func(tx *storeTx) error {
				switch change {
				case "downgrade":
					x.s.cfg.Members["bob"] = "viewer"
				case "owner":
					b.Owner = "bob"
				case "project":
					b.Project = "different"
				}
				if e := put(tx, "sandbox", b.ID, b); e != nil {
					return e
				}
				return x.s.reconcileStoredSSH(tx)
			}); e != nil {
				t.Fatal(e)
			}
			ks, e := readSSHKeys(x.s.store.db, b)
			v := ks.Subjects["bob"]
			if e != nil || !v.Disabled || v.Revision != 2 || len(v.Keys) > 0 {
				t.Fatal("stale persisted authority", e)
			}
			x.confirm(t, false)
		})
	}
}

func TestSSHConfirmationBatch(t *testing.T) {
	x := issuedSSH(t)
	req := protocol.ConnectionRequest{SandboxID: x.b.ID, Action: protocol.ActionSSHTunnel, SourcePeerKey: key.NewNode().Public().String(), SSHProfile: protocol.SSHShell}
	st, body := x.request(x.client, x.bob, "POST", "/v1/connections", "", req)
	conn := decode[protocol.Connection](t, st, body, 201)
	grant, err := authz.Verify(x.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, x.s.now())
	if err != nil {
		t.Fatal(err)
	}
	second := protocol.SSHCheck{GrantID: grant.ID, StreamID: "stream-two", SessionID: "session-two", Open: true}
	batch := protocol.SSHConfirmRequest{Nonce: "nonce-test", Sessions: []protocol.SSHCheck{x.check, second}}
	for i := range 2 {
		st, body = x.request(x.device, "", "POST", "/v1/nodes/self/ssh-confirm", "", batch)
		reply := decode[protocol.SSHConfirmReply](t, st, body, 200)
		if len(reply.Allowed) != 2-i || reply.Allowed[x.check.SessionID].Projection.Slot == "" {
			t.Fatal("batch admitted replay or dropped live stream")
		}
	}
	batch.Sessions = append(batch.Sessions, x.check)
	st, _ = x.request(x.device, "", "POST", "/v1/nodes/self/ssh-confirm", "", batch)
	if st != 400 {
		t.Fatal("duplicate session accepted")
	}
}

func checkSSHProjection(t *testing.T, f *fixture, path, token string, ready bool) {
	t.Helper()
	status, body := f.request(f.client, token, "GET", path+"info", "", nil)
	if ready {
		decode[protocol.SSHBinding](t, status, body, 200)
	} else if status != 409 || !strings.Contains(string(body), "ssh_pending") {
		t.Fatalf("stale info: %d %s", status, body)
	}
	status, body = f.request(f.client, token, "GET", path+"keys", "", nil)
	keys := decode[protocol.SSHKeyList](t, status, body, 200)
	if keys.Revision != 1 || ready && keys.AppliedRevision != 1 || !ready && keys.AppliedRevision != 0 {
		t.Fatalf("unexpected applied state: %s", body)
	}
}

func TestSSHReportInvalidation(t *testing.T) {
	t.Run("other-subject", func(t *testing.T) {
		x := issuedSSH(t)
		st, body := x.request(x.client, x.alice, "POST", x.path+"keys", "", protocol.SSHAdd{Keys: []string{publicSSH(t, 3)}})
		decode[protocol.SSHKeyList](t, st, body, 202)
		reply := x.sync(t, 200)
		if len(reply.Desired) != 1 {
			t.Fatal(reply)
		}
		p := reply.Desired[0]
		p.Keys = nil
		x.ack.Applied = append(x.ack.Applied, p)
		x.sync(t, 200)
		checkSSHProjection(t, x.fixture, x.path, x.alice, true)
		st, body = x.request(x.client, x.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
		decode[map[string]bool](t, st, body, 200)
		if _, ok := x.s.sshReports[x.b.ID].applied[x.ack.Applied[0].Slot]; ok {
			t.Fatal("retained revoked subject's SSH acknowledgement")
		}
		checkSSHProjection(t, x.fixture, x.path, x.alice, true)
	})
	for _, change := range []string{"revoked", "offline", "peer-mismatch", "missing-lease", "node-revoke", "peer-clear", "owner-stop", "deferred-stop", "member-node"} {
		t.Run(change, func(t *testing.T) {
			x := issuedSSH(t)
			checkSSHProjection(t, x.fixture, x.path, x.bob, true)
			n, err := get[protocol.Node](x.s.store.db, "node", x.b.NodeID)
			if err != nil {
				t.Fatal(err)
			}
			// Keep an unrelated entry to catch blanket eviction.
			x.s.sshReports["untouched"] = sshReport{node: "another-node"}
			switch change {
			case "revoked", "offline", "peer-mismatch", "missing-lease":
				// Change persistent state without an invalidation event to exercise
				// the last-read checks independently of the mutation hooks.
				switch change {
				case "revoked":
					n.Revoked = true
				case "offline":
					n.LastSeen = x.s.now().Add(-31 * time.Second)
				case "peer-mismatch":
					n.PeerKey = key.NewNode().Public().String()
				case "missing-lease":
					n.OwnerKind = "project"
				}
				if err = put(x.s.store.db, "node", n.ID, n); err != nil {
					t.Fatal(err)
				}
				checkSSHProjection(t, x.fixture, x.path, x.bob, false)
			case "node-revoke", "member-node":
				target := map[string]string{"kind": "node", "id": n.ID}
				if change == "member-node" {
					n.Owner = "bob"
					if err = put(x.s.store.db, "node", n.ID, n); err != nil {
						t.Fatal(err)
					}
					// No subject slot for the revoked user on this second sandbox.
					x.s.sshReports["other-on-revoked-node"] = sshReport{node: n.ID}
					target = map[string]string{"kind": "member", "id": "bob"}
				}
				st, body := x.request(x.client, x.alice, "POST", "/v1/revocations", "", target)
				decode[map[string]bool](t, st, body, 200)
				if _, ok := x.s.sshReports["other-on-revoked-node"]; ok {
					t.Fatal("forgot sandbox on revoked member's node")
				}
			case "peer-clear":
				st, body := x.request(x.device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{})
				decode[protocol.ReportReceipt](t, st, body, 200)
			case "owner-stop", "deferred-stop":
				who := x.alice
				if change == "deferred-stop" {
					setShare(t, x.fixture, x.b.ID, "manage")
					who = x.bob
				}
				st, body := x.request(x.client, who, "POST", "/v1/sandboxes/"+x.b.ID+"/actions", "ssh-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: x.b.Revision})
				decode[protocol.Operation](t, st, body, 202)
				if change == "deferred-stop" {
					if _, ok := x.s.sshReports[x.b.ID]; !ok {
						t.Fatal("uncommitted delegated request evicted report")
					}
					st, body = x.request(x.device, "", "GET", "/v1/nodes/self/commands", "", nil)
					decode[protocol.Desired](t, st, body, 200)
				}
			}
			if _, ok := x.s.sshReports[x.b.ID]; ok {
				t.Fatal("retained SSH report")
			}
			if _, ok := x.s.sshReports["untouched"]; !ok {
				t.Fatal("evicted another node")
			}
			if change != "member-node" {
				checkSSHProjection(t, x.fixture, x.path, x.bob, false)
			}
		})
	}
}

func TestSSHProjectLeaseInvalidation(t *testing.T) {
	f := newFixture(t, "operator")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	device := pairClient(t, p, en)
	acquire := func(id string) protocol.NodeLease {
		st, body := f.request(device, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: id})
		return decode[protocol.NodeLease](t, st, body, 200)
	}
	lease := acquire("agent-one")
	// Keep the sandbox, transport and report fresh across the lease boundary.
	now := lease.ExpiresAt.Add(-2 * time.Second)
	f.s.now = func() time.Time { return now }
	n := en.Node
	n.Address = "private-transport"
	n.PeerKey = key.NewNode().Public().String()
	n.LastSeen = now
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	b := spec(n.ID, "leased-ssh")
	b.ID, b.Owner, b.Project = protocol.NewID("sbx"), "alice", "poc"
	b.Generation, b.Revision = 1, 1
	b.Desired, b.Observed, b.Readiness, b.BootID = "running", "running", "ready", "boot-1"
	if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + b.ID + "/ssh/"
	st, body := f.request(f.client, f.alice, "POST", path+"keys", "", protocol.SSHAdd{Keys: []string{publicSSH(t, 1)}})
	decode[protocol.SSHKeyList](t, st, body, 202)
	ack := protocol.SSHSyncRequest{SandboxID: b.ID, Generation: b.Generation, BootID: b.BootID, HostPublicKey: publicSSH(t, 2)}
	syncReport := func() protocol.SSHSyncReply {
		st, body := f.request(device, "", "POST", "/v1/nodes/self/ssh-sync?instance_id="+lease.InstanceID+"&lease_epoch="+strconv.FormatInt(lease.Epoch, 10), "", ack)
		return decode[protocol.SSHSyncReply](t, st, body, 200)
	}
	reply := syncReport()
	if len(reply.Desired) != 1 {
		t.Fatal("missing lease-bound slot")
	}
	ack.Applied = reply.Desired
	ack.Applied[0].Keys = nil
	syncReport()
	checkSSHProjection(t, f, path, f.alice, true)
	// Invalidate through just the database and keep the in-memory lease stale.
	for _, which := range []string{"epoch", "expiry"} {
		changed := lease
		if which == "epoch" {
			changed.Epoch++
		} else {
			changed.ExpiresAt = now
		}
		if err := put(f.s.store.db, "node-lease", n.ID, changed); err != nil {
			t.Fatal(err)
		}
		checkSSHProjection(t, f, path, f.alice, false)
		if err := put(f.s.store.db, "node-lease", n.ID, lease); err != nil {
			t.Fatal(err)
		}
		syncReport()
		checkSSHProjection(t, f, path, f.alice, true)
	}
	lease = acquire("agent-one")
	if _, ok := f.s.sshReports[b.ID]; !ok {
		t.Fatal("renewal dropped current report")
	}
	now = lease.ExpiresAt.Add(-time.Second)
	n.LastSeen = now
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	syncReport()
	now = lease.ExpiresAt
	if next := acquire("agent-two"); next.Epoch <= lease.Epoch {
		t.Fatal("lease did not rotate")
	}
	if _, ok := f.s.sshReports[b.ID]; ok {
		t.Fatal("lease rotation retained report")
	}
	checkSSHProjection(t, f, path, f.alice, false)
}
