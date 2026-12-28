package control

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func pairedHandover(t *testing.T) (*fixture, *http.Client, protocol.Node, protocol.PlannedRelease) {
	t.Helper()
	f := newFixture(t, "owner")
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	c := pairClient(t, p, en)
	l := acquireForTest(t, f, c)
	b := protocol.Handover{Project: en.Node.Project, NodeID: en.Node.ID, InstanceID: l.InstanceID, LeaseEpoch: l.Epoch, AttemptID: protocol.NewID("attempt")}
	return f, c, en.Node, protocol.PlannedRelease{Handover: b, Nonce: protocol.NewID("nonce")}
}
func acquireForTest(t *testing.T, f *fixture, c *http.Client) protocol.NodeLease {
	t.Helper()
	code, body := f.request(c, "", "POST", "/v1/nodes/self/lease", "", protocol.NodeLeaseRequest{InstanceID: protocol.NewID("agent")})
	return decode[protocol.NodeLease](t, code, body, 200)
}

func TestPlannedRelease(t *testing.T) {
	f, c, n, req := pairedHandover(t)
	post := func(path string, v any, want int) []byte {
		t.Helper()
		code, body := f.request(c, "", "POST", "/v1/nodes/self/"+path, "", v)
		if code != want {
			t.Fatalf("%s: %d want %d: %s", path, code, want, body)
		}
		return body
	}
	report := protocol.Report{InstanceID: req.InstanceID, LeaseEpoch: req.LeaseEpoch}
	receipt := decode[protocol.ReportReceipt](t, 200, post("reports", report, 200), 200)
	if !receipt.Accepted || receipt.InstanceID != req.InstanceID || receipt.NodeID != n.ID || receipt.LeaseEpoch != req.LeaseEpoch || receipt.ServerTime.IsZero() || !receipt.ServerTime.Before(receipt.LeaseExpiresAt) {
		t.Fatal(receipt)
	}
	for _, g := range []protocol.Grant{{ID: "source", SourceNodeID: n.ID, SourceLeaseEpoch: req.LeaseEpoch}, {ID: "target", TargetNodeID: n.ID, TargetLeaseEpoch: req.LeaseEpoch}} {
		g.ExpiresAt = f.s.now().Add(time.Minute)
		if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
			t.Fatal(err)
		}
	}
	const release = "lease/release"
	bad := req
	bad.LeaseEpoch++
	post(release, bad, 409)
	bad = req
	bad.InstanceID = "another"
	post(release, bad, 409)
	bad = req
	bad.Project = "another"
	post(release, bad, 403)
	bad = req
	bad.NodeID = "another"
	post(release, bad, 403)
	for range 2 {
		if got := decode[protocol.PlannedRelease](t, 200, post(release, req, 200), 200); got != req {
			t.Fatal(got)
		}
	}
	for _, id := range []string{"source", "target"} {
		if _, err := get[string](f.s.store.db, "revoked-grant", id); err != nil {
			t.Fatal(err)
		}
	}
	post("reports", report, 409)
	post("lease", protocol.NodeLeaseRequest{InstanceID: req.InstanceID}, 409)
	bad = req
	bad.Nonce = "different"
	post(release, bad, 409)
	next := acquireForTest(t, f, c)
	post(release, req, 200)
	if next.InstanceID == req.InstanceID || next.Epoch <= req.LeaseEpoch {
		t.Fatal(next)
	}
	post("reports", protocol.Report{InstanceID: next.InstanceID, LeaseEpoch: next.Epoch}, 200)
	// A failed trial may leave an unexpired lease. Simulate its expiry, then
	// acquire as the restored binary without copying either holder identity.
	now := next.ExpiresAt.Add(time.Second)
	f.s.now = func() time.Time { return now }
	restored := acquireForTest(t, f, c)
	if restored.Epoch <= next.Epoch || restored.InstanceID == next.InstanceID || restored.InstanceID == req.InstanceID {
		t.Fatal(restored)
	}
	if held, err := f.s.handoverActive(n); err != nil || !held {
		t.Fatal("missing hold")
	}
	now = now.Add(handoverTTL)
	if held, err := f.s.handoverActive(n); err != nil || held {
		t.Fatal("stranded hold")
	}
}

func TestHandoverProbe(t *testing.T) {
	isolateEgressRelay()
	f, c, n, req := pairedHandover(t)
	code, body := f.request(c, "", "POST", "/v1/nodes/self/lease/release", "", req)
	decode[protocol.PlannedRelease](t, code, body, 200)
	l := acquireForTest(t, f, c)
	b := req.Handover
	b.InstanceID, b.LeaseEpoch = l.InstanceID, l.Epoch
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var calls atomic.Int32
	target, err := transport.NewServer(ctx, transport.Config{Region: relay.Region, KeyPath: filepath.Join(t.TempDir(), "peer"), NodeID: n.ID, GrantPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, errors.New("no sandbox")
		},
		Authorize: func(_ context.Context, g protocol.Grant) error {
			if g.TargetNodeID != n.ID || g.TargetLeaseEpoch != l.Epoch || g.Project != n.Project || g.Actor != protocol.HandoverProbeActor+l.InstanceID || g.Action != "node-probe" || !protocol.ValidID(g.ProbeNonce) || calls.Add(1) != 1 {
				return errors.New("bad scope or replay")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() { _ = target.Run(ctx) }()
	code, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: l.InstanceID, LeaseEpoch: l.Epoch, Address: target.Address(), PeerKey: target.PeerKey()})
	if decode[protocol.ReportReceipt](t, code, body, 200).AccessLeaseEpoch != 0 {
		t.Fatal("report verified access")
	}
	check := func(path string, v any, status int) {
		t.Helper()
		code, body := f.request(c, "", "POST", "/v1/nodes/self/lease/"+path, "", v)
		if code != status {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		if status == 200 && decode[protocol.Handover](t, code, body, status) != b {
			t.Fatal("wrong binding")
		}
	}
	check("ready", b, 409)
	check("probe", req, 400) // no HTTP nonce/result allowed
	wrong := b
	wrong.NodeID = "other"
	check("probe", wrong, 403)
	wrong = b
	wrong.Project = "other"
	check("probe", wrong, 403)
	wrong = b
	wrong.InstanceID = req.InstanceID
	check("probe", wrong, 409)
	wrong = b
	wrong.LeaseEpoch--
	check("probe", wrong, 409)
	check("probe", b, 200)
	check("probe", b, 409)
	node, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	if err != nil || node.AccessLeaseEpoch != l.Epoch || node.AccessVerifiedAt.IsZero() || calls.Load() != 1 {
		t.Fatal("transport not verified", err)
	}
	check("ready", b, 200)
	if held, err := f.s.handoverActive(n); err != nil || held {
		t.Fatal("hold not cleared")
	}
}

func TestHandoverLifecycleOnly(t *testing.T) {
	f, c, n, req := pairedHandover(t)
	code, body := f.request(c, "", "POST", "/v1/nodes/self/lease/release", "", req)
	decode[protocol.PlannedRelease](t, code, body, 200)
	l := acquireForTest(t, f, c)
	b := req.Handover
	b.InstanceID, b.LeaseEpoch = l.InstanceID, l.Epoch
	code, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: l.InstanceID, LeaseEpoch: l.Epoch})
	if decode[protocol.ReportReceipt](t, code, body, 200).AccessLeaseEpoch != 0 {
		t.Fatal("report forged access")
	}
	code, body = f.request(c, "", "POST", "/v1/nodes/self/lease/ready", "", b)
	decode[protocol.Handover](t, code, body, 200)
	current, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	if err != nil || !current.AccessVerifiedAt.IsZero() || current.AccessLeaseEpoch != 0 {
		t.Fatal("access without transport")
	}
	if held, err := f.s.handoverActive(n); err != nil || held {
		t.Fatal("stuck cordon")
	}
}
