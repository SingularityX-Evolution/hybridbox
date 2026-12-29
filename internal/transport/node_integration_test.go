//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// A clean EOF on the encrypted stream must also stop the test echo service.
type echoPipe struct{ net.Conn }

func (p echoPipe) CloseWrite() error { return p.Close() }

func TestNodeTransportLifecycle(t *testing.T) {
	if !relayOnly(t) {
		return
	}
	ctx := t.Context()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	relay := func(id tailcfg.DERPRegionID, code string) *tailcfg.DERPRegion {
		t.Helper()
		r, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		region := r.Region.Clone()
		region.RegionID, region.RegionCode = id, code
		for _, node := range region.Nodes {
			node.RegionID = id
		}
		return region
	}
	home, away := relay(901, "home"), relay(902, "away")
	config := func(id string, region *tailcfg.DERPRegion) Config {
		sb := testState()
		sb.NodeID = id
		cfg := policyServer(sb).cfg
		cfg.NodeID, cfg.KeyPath, cfg.GrantPublicKey = id, filepath.Join(dir, id), pub
		cfg.Region, cfg.DisableSTUN = region, region != nil
		cfg.Dial = func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
			return echoPipe{a}, nil
		}
		return cfg
	}
	start := func(cfg Config) *Server {
		t.Helper()
		s, err := NewServer(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		go func() { _ = s.Run(ctx) }()
		return s
	}
	connect := func(c *Client, src, dst *Server) net.Conn {
		t.Helper()
		g := testGrant()
		g.ID, g.IssuedAt, g.SourcePeerKey, g.TargetNodeID = protocol.NewID("grant"), time.Now(), c.PeerKey(), dst.cfg.NodeID
		if src != nil {
			g.LinkID, g.SourceNodeID, g.SourceSandboxID, g.SourceGeneration = "link-a", src.cfg.NodeID, "source", 1
		}
		grant, err := authz.Sign(priv, g)
		if err != nil {
			t.Fatal(err)
		}
		// Keep established streams alive through the subsequent assertions.
		dial, cancel := context.WithTimeout(ctx, 15*time.Second)
		t.Cleanup(cancel)
		start := time.Now()
		conn, err := c.Connect(dial, grant)
		if err != nil {
			t.Fatalf("connect to %s: %v", dst.cfg.NodeID, err)
		}
		t.Cleanup(func() { conn.Close() })
		if time.Since(start) >= 4*time.Second {
			t.Fatalf("slow connect to %s", dst.cfg.NodeID)
		}
		checkEcho(t, conn)
		return conn
	}

	// Add a foreign DERP route before the first management connection.
	a, b := start(config("compute", home)), start(config("target", away))
	checkHome := func() {
		t.Helper()
		if self := a.tail.Status().Self; self == nil || self.Relay != "home" {
			t.Fatal("lost home relay")
		}
	}
	checkHome()
	if handler, handled := a.tail.stack.GetUDPHandlerForFlow(netip.AddrPort{}, netip.AddrPort{}); handler != nil || !handled {
		t.Fatal("UDP forwarding enabled")
	}
	out := a.Client(b.Address())
	defer out.Close()
	stream := connect(out, a, b)
	checkHome()
	admin := start(config("admin", home))
	mgmt := admin.Client(a.Address())
	defer mgmt.Close()
	management := connect(mgmt, nil, a)
	expire := func() { b.tail.reapInbound(time.Now().Add(inboundIdleTTL + time.Second)) }
	expire()
	// A failed cached attempt on a sibling handle must not close a live TCP stream.
	sibling := a.Client(b.Address())
	defer sibling.Close()
	attempts := 0
	err = sibling.shared.up(ctx, sibling.tail, func(attempt context.Context, _ *nodePeer) error {
		attempts++
		if deadline, ok := attempt.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Fatal("transport attempt escaped the setup budget")
		}
		if attempts == 1 {
			return context.DeadlineExceeded
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("retry count %d: %v", attempts, err)
	}
	sibling.Close()
	checkEcho(t, stream)
	checkEcho(t, management)
	stream.Close()
	ip := nodeIP(a.tail.self.Key())
	deadline := time.Now().Add(time.Second)
	for {
		b.tail.update.Lock()
		p := b.tail.peer(ip)
		idle := p != nil && p.active == 0
		b.tail.update.Unlock()
		if idle {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inbound stream not released")
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.tail.reapInbound(time.Now())
	if b.tail.peer(ip) == nil {
		t.Fatal("lost handshake grace period")
	}
	out.Close()
	checkHome()
	expire()
	if b.tail.peer(ip) != nil {
		t.Fatal("idle inbound peer retained")
	}
	reverse := b.Client(a.Address())
	defer reverse.Close()
	back := connect(reverse, b, a)
	checkEcho(t, management)
	back.Close()
	reverse.Close()

	// One leased handle multiplexes many flows. A concurrent cached dial
	// timing out must leave the existing flow and its WireGuard keys intact.
	leasedSrc := start(config("leased", home))
	leased := leasedSrc.ClientForLease(b.Address(), 1)
	defer leased.Close()
	live := connect(leased, leasedSrc, b)
	handshake := func() time.Time {
		t.Helper()
		p := leasedSrc.tail.Status().Peer[b.tail.self.Key()]
		if p == nil || p.LastHandshake.IsZero() {
			t.Fatal("missing leased peer handshake")
		}
		return p.LastHandshake
	}
	before := handshake()
	attempts = 0
	err = leased.shared.up(ctx, leased.tail, func(attempt context.Context, p *nodePeer) error {
		attempts++
		if deadline, ok := attempt.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Fatal("transport attempt escaped the setup budget")
		}
		if attempts == 1 {
			leasedSrc.tail.update.Lock()
			single := p.epoch == 1 && len(p.handles) == 1
			leasedSrc.tail.update.Unlock()
			if !single {
				t.Fatal("expected a sole leased handle")
			}
			checkEcho(t, live)
			<-attempt.Done()
			return attempt.Err()
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("leased retry count %d: %v", attempts, err)
	}
	checkEcho(t, live)
	if !handshake().Equal(before) {
		t.Fatal("cached dial timeout reset the live WireGuard session")
	}
	live.Close()
	leased.Close()

	// The target restarts twice with its original keys. Neither the address
	// nor a lease epoch signals that its peer table has been lost.
	legacy := start(config("legacy", away))
	c := a.Client(legacy.Address())
	defer c.Close()
	old := connect(c, a, legacy)
	restart := func() {
		t.Helper()
		addr := legacy.Address()
		legacy.Close()
		legacy = start(config("legacy", away))
		if addr != legacy.Address() {
			t.Fatal("legacy identity changed")
		}
	}
	restart()
	connect(c, a, legacy).Close()
	old.Close()
	restart()
	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if status, err := c.ObservePath(probe); err != nil || status.Kind != protocol.TransportPathDERPRelay {
		t.Fatalf("path after restart: %s, %v", status.Kind, err)
	}
	connect(c, a, legacy).Close()
	checkHome()

	dm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{home.RegionID: home}})
	}))
	defer dm.Close()
	cfg := config("mapped", nil)
	cfg.DERPMapURL = dm.URL
	mapped := start(cfg)
	if mapped.effectiveRegion == nil || mapped.effectiveRegion == mapped.tail.regions[home.RegionID] || mapped.PathStatus().DERPRegionID != int(home.RegionID) || !mapped.PathStatus().STUNEnabled {
		t.Fatal("missing or aliased selected region metadata")
	}
	testObserveClose(t, mapped, legacy)
}

func testObserveClose(t *testing.T, src, dst *Server) {
	t.Helper()
	arrived, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	ci, err := tailcat.ParseAddr(tailcat.Addr(dst.Address()))
	if err != nil {
		t.Fatal(err)
	}
	ci.Region, ci.RegionID = nil, 902
	client := src.Client(string(ci.Addr()))
	client.SetDERPMapURL(slow.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := client.ObservePath(ctx); done <- err }()
	select {
	case <-arrived:
	case err := <-done:
		t.Fatalf("map fetch skipped: %v", err)
	case <-ctx.Done():
		t.Fatal("map fetch did not start")
	}
	start := time.Now()
	client.Close()
	if err := <-done; err == nil || time.Since(start) >= time.Second {
		t.Fatalf("Close did not cancel map fetch promptly: %v", err)
	}
}

func TestInvalidRelayMap(t *testing.T) {
	for _, body := range []string{`{"Regions":{"901":null}}`, `{"Regions":{"901":{"RegionID":901,"Nodes":[]}}}`, `{"Regions":{"901":{"RegionID":901,"Nodes":[null]}}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		defer srv.Close()
		if n, _, _, err := newNodeTransport(t.Context(), tailcat.NewPrivateKey(), nil, srv.URL); err == nil {
			n.Close()
			t.Fatal("accepted malformed relay map")
		}
	}
}

func TestInboundPeerLimit(t *testing.T) {
	n := nodeTransport{life: t.Context(), inbound: maxInboundPeers, self: transportNode(1, key.NewNode().Public(), key.NewDisco().Public(), 1)}
	if _, err := n.addPeer(key.NewNode().Public(), key.NewDisco().Public(), n.psk, nil, nil); err == nil {
		t.Fatal("exceeded inbound peer limit")
	}
}

func TestSharedSetupDeadlineBeforeHeader(t *testing.T) {
	disableExternalChecks(t)
	relay, err := NewLocalRelay(t.Context(), "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	cfg := policyServer(testState()).cfg
	cfg.KeyPath = filepath.Join(t.TempDir(), "key")
	cfg.GrantPublicKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	cfg.Region = relay.Region
	server, err := NewServer(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	absent := tailcat.NewPrivateKey().Public
	absent.Region = []*tailcfg.DERPRegion{relay.Region}
	c := server.Client(string(absent.Addr()))
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	start := time.Now()
	_, err = c.Connect(ctx, protocol.SignedGrant{})
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || time.Since(start) < 10*time.Second {
		t.Fatalf("wrong setup timer after %v", time.Since(start))
	}
}
