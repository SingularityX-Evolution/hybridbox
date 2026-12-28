package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sync"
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
	foreignAttempt := b
	foreignAttempt.AttemptID = "other"
	check("probe", foreignAttempt, 409)
	check("ready", foreignAttempt, 409)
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

func TestPlannedReleaseSandboxFence(t *testing.T) {
	f, c, n, req := pairedHandover(t)
	release := func(want int) {
		t.Helper()
		code, body := f.request(c, "", "POST", "/v1/nodes/self/lease/release", "", req)
		if code != want {
			t.Fatalf("release status=%d body=%s", code, body)
		}
		if want == 409 {
			if decode[protocol.APIError](t, code, body, 409).Code != "node_busy" {
				t.Fatal("wrong conflict")
			}
			l, err := get[protocol.NodeLease](f.s.store.db, "node-lease", n.ID)
			if err != nil || l.Epoch != req.LeaseEpoch || !l.ExpiresAt.After(f.s.now()) {
				t.Fatal("busy release changed lease")
			}
			if held, err := f.s.handoverActive(n); err != nil || held {
				t.Fatal("busy release changed hold")
			}
		}
	}
	for _, state := range [][2]string{{"running", "stopped"}, {"stopped", "running"}, {"", "starting"}, {"deleting", "absent"}, {"unknown", ""}} {
		b := protocol.Sandbox{ID: "sandbox-fence", NodeID: n.ID, Project: n.Project, Desired: state[0], Observed: state[1]}
		if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
			t.Fatal(err)
		}
		release(409)
	}
	for _, b := range []protocol.Sandbox{{ID: "sandbox-fence", NodeID: n.ID, Desired: "deleted", Observed: "absent"}, {ID: "elsewhere", NodeID: "other", Desired: "running"}} {
		if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
			t.Fatal(err)
		}
	}
	release(200)
}

func TestHandoverCooldown(t *testing.T) {
	f, c, n, req := pairedHandover(t)
	now := time.Now()
	f.s.now = func() time.Time { return now }
	post := func(path string, v any, want int) {
		t.Helper()
		code, body := f.request(c, "", "POST", "/v1/nodes/self/"+path, "", v)
		if code != want {
			t.Fatalf("%s status=%d body=%s", path, code, body)
		}
	}
	post("lease/release", req, 200)
	l := acquireForTest(t, f, c)
	b := req.Handover
	b.InstanceID, b.LeaseEpoch = l.InstanceID, l.Epoch
	post("lease/ready?check=1", b, 200)
	if held, e := f.s.handoverActive(n); e != nil || !held {
		t.Fatal("readiness check lifted hold")
	}
	for range 2 {
		post("lease/ready", b, 200)
		post("lease/release", req, 200)
	}
	h, err := loadHandover(f.s.store.db, n)
	if err != nil || !h.CooldownUntil.Equal(now.Add(handoverCooldown)) || h.Expires.After(now) {
		t.Fatal("cooldown lost", err)
	}
	b.AttemptID = protocol.NewID("next")
	next := protocol.PlannedRelease{Handover: b, Nonce: protocol.NewID("nonce")}
	post("lease/release", next, 429)
	now = now.Add(20 * time.Second)
	post("reports", protocol.Report{InstanceID: l.InstanceID, LeaseEpoch: l.Epoch}, 200)
	now = now.Add(handoverCooldown - 20*time.Second)
	post("lease/release", next, 200)
}

// Use a real encrypted connection per attempt, including the failed dials.
// Each device reports only its own peer and current lease.
type probeDevice struct {
	client  *http.Client
	binding protocol.Handover
	url     string
}

func newProbeDevice(t *testing.T, f *fixture, c *http.Client, b protocol.Handover, authorize func(protocol.Grant) error) probeDevice {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	relay, e := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	t.Cleanup(func() { cancel(); relay.Close() })
	server, e := transport.NewServer(ctx, transport.Config{Region: relay.Region, KeyPath: filepath.Join(t.TempDir(), "peer"), NodeID: b.NodeID, GrantPublicKey: f.s.grantKey.Public().(ed25519.PublicKey),
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, errors.New("no sandbox")
		},
		Authorize: func(_ context.Context, g protocol.Grant) error {
			if g.TargetNodeID != b.NodeID || g.TargetLeaseEpoch != b.LeaseEpoch || g.Actor != protocol.HandoverProbeActor+b.InstanceID || g.Project != b.Project || g.Action != "node-probe" {
				return errors.New("wrong probe scope")
			}
			return authorize(g)
		}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cancel(); server.Close() })
	go func() { _ = server.Run(ctx) }()
	code, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: b.InstanceID, LeaseEpoch: b.LeaseEpoch, Address: server.Address(), PeerKey: server.PeerKey()})
	if decode[protocol.ReportReceipt](t, code, body, 200).AccessLeaseEpoch != 0 {
		t.Fatal("premature verification")
	}
	return probeDevice{c, b, f.http.URL + "/v1/nodes/self/lease/probe"}
}
func (d probeDevice) probe() (int, string) {
	raw, _ := json.Marshal(d.binding)
	resp, err := d.client.Post(d.url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return 429, resp.Header.Get("Retry-After")
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}
func TestHandoverRecoveryProbe(t *testing.T) {
	isolateEgressRelay()
	for _, mode := range []string{"missing", "expired", "previous-attempt", "exhausted"} {
		t.Run(mode, func(t *testing.T) {
			f, c, n, req := pairedHandover(t)
			if mode == "missing" {
				// Simulate a crash before the release reached control.
				l, err := get[protocol.NodeLease](f.s.store.db, "node-lease", n.ID)
				if err != nil {
					t.Fatal(err)
				}
				l.ExpiresAt = f.s.now().Add(-time.Second)
				if err = put(f.s.store.db, "node-lease", n.ID, l); err != nil {
					t.Fatal(err)
				}
			} else {
				status, body := f.request(c, "", "POST", "/v1/nodes/self/lease/release", "", req)
				decode[protocol.PlannedRelease](t, status, body, 200)
				h, err := loadHandover(f.s.store.db, n)
				if err != nil {
					t.Fatal(err)
				}
				h.Expires = f.s.now().Add(-time.Second)
				if err = put(f.s.store.db, "node-handover", n.ID, h); err != nil {
					t.Fatal(err)
				}
			}
			l := acquireForTest(t, f, c)
			b := req.Handover
			if mode == "previous-attempt" {
				b.AttemptID = protocol.NewID("recovery")
			}
			b.InstanceID, b.LeaseEpoch = l.InstanceID, l.Epoch
			var seen sync.Map
			var calls atomic.Int32
			d := newProbeDevice(t, f, c, b, func(g protocol.Grant) error {
				if _, duplicate := seen.LoadOrStore(g.ProbeNonce, true); duplicate {
					t.Error("nonce reused")
				}
				if calls.Add(1) == 1 || mode == "exhausted" {
					return errors.New("transient failure")
				}
				return nil
			})
			if code, body := d.probe(); code != 503 {
				t.Fatal(code, body)
			}
			h, err := loadHandover(f.s.store.db, n)
			if err != nil || h.Verified != 0 || h.ProbeCount != 1 {
				t.Fatal("failed probe marked healthy", err)
			}
			if mode == "exhausted" {
				for _, want := range []int{503, 409, 409} {
					if code, body := d.probe(); code != want {
						t.Fatal(code, body)
					}
				}
				if calls.Load() != protocol.MaxHandoverProbes {
					t.Fatal("retry bound", calls.Load())
				}
				return
			}
			if code, body := d.probe(); code != 200 {
				t.Fatal(code, body)
			}
			for range 2 {
				status, body := f.request(c, "", "POST", "/v1/nodes/self/lease/ready", "", b)
				if decode[protocol.Handover](t, status, body, 200) != b {
					t.Fatal("binding mismatch")
				}
			}
			current, err := get[protocol.Node](f.s.store.db, "node", n.ID)
			if err != nil || current.AccessVerifiedAt.IsZero() || current.AccessLeaseEpoch != l.Epoch || calls.Load() != 2 {
				t.Fatal("recovery failed", err)
			}
			if code, _ := d.probe(); code != 409 {
				t.Fatal("verified probe replayed")
			}
		})
	}
}

func TestHandoverProbeConcurrency(t *testing.T) {
	isolateEgressRelay()
	f := newFixture(t, "owner")
	var devices []probeDevice
	release := make(chan struct{})
	started := make(chan struct{}, maxConcurrentHandoverProbes+1)
	for i := 0; i <= maxConcurrentHandoverProbes; i++ {
		p := newPairing(t, f)
		p.approve(t, f)
		en := p.exchange(t, f)
		c := pairClient(t, p, en)
		l := acquireForTest(t, f, c)
		b := protocol.Handover{NodeID: en.Node.ID, Project: en.Node.Project, InstanceID: l.InstanceID, LeaseEpoch: l.Epoch, AttemptID: protocol.NewID("attempt")}
		devices = append(devices, newProbeDevice(t, f, c, b, func(protocol.Grant) error {
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-t.Context().Done():
				return context.Canceled
			}
		}))
	}
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	results := make(chan int, maxConcurrentHandoverProbes)
	for _, d := range devices[:maxConcurrentHandoverProbes] {
		go func() { code, _ := d.probe(); results <- code }()
		select {
		case <-started:
		case code := <-results:
			t.Fatal("unexpected early result", code)
		case <-time.After(12 * time.Second):
			t.Fatal("no outbound probe")
		}
		if code, header := d.probe(); code != 429 || header != "1" {
			t.Fatal("missing per-node limit", code, header)
		}
	}
	next := devices[maxConcurrentHandoverProbes]
	if code, header := next.probe(); code != 429 || header != "1" {
		t.Fatal("missing global limit", code, header)
	}
	unblock()
	for range maxConcurrentHandoverProbes {
		if code := <-results; code != 200 {
			t.Fatal("blocked probe", code)
		}
	}
	if code, body := next.probe(); code != 200 {
		t.Fatal("retry after capacity returned", code, body)
	}
}
