package control

import (
	"crypto/ed25519"
	"net/http"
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
