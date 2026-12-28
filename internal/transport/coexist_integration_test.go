//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// Direct UDP masks the duplicate DERP registration. Run in a separate
// process so magicsock reads the debug knob at startup and other tests
// remain free to exercise direct paths.
func relayOnly(t *testing.T) bool {
	t.Helper()
	if os.Getenv("HBX_TEST_COEXIST") != "1" {
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=60s")
		child.Env = append(os.Environ(), "HBX_TEST_COEXIST=1", "IN_TS_TEST=true", "TS_DEBUG_NEVER_DIRECT_UDP=true")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("relay-only coexistence: %v\n%s", err, output)
		}
		return false
	}
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	return true
}

func TestCreatorTransportCoexistence(t *testing.T) {
	if !relayOnly(t) {
		return
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sb := testState()
	sb.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true}
	dir := t.TempDir()
	start := func(id string) *Server {
		t.Helper()
		cfg := Config{NodeID: id, KeyPath: filepath.Join(dir, id), Region: relay.Region, DisableSTUN: true, GrantPublicKey: pub,
			Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
				return sb, protocol.Service{ID: "service-a", SandboxID: sb.ID, Project: sb.Project, Port: 8000}, nil
			},
			Authorize: func(context.Context, protocol.Grant) error { return nil },
		}
		if id == "creator" {
			cfg.Egress = func(_ context.Context, _ protocol.Sandbox, _ protocol.Grant, c net.Conn) error {
				_, err := io.Copy(c, c)
				return err
			}
		} else {
			cfg.Dial = func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
				a, b := net.Pipe()
				go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
				return a, nil
			}
		}
		server, err := NewServer(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = server.Run(ctx) }()
		return server
	}
	compute := start(sb.NodeID)
	defer compute.Close()
	exit := start("creator")
	defer exit.Close()
	mgmt := NewClient(compute.Address())
	defer mgmt.Close()
	signed := func(src string, epoch int64) (string, protocol.SignedGrant) {
		t.Helper()
		g := testGrant()
		g.ID = protocol.NewID("grant")
		g.SourcePeerKey = src
		g.IssuedAt = time.Now().UTC()
		g.ExpiresAt = g.IssuedAt.Add(time.Minute)
		if epoch > 0 {
			g.Action, g.ServiceID, g.TargetNodeID = "egress", "", "creator"
			g.SourceNodeID, g.TargetLeaseEpoch = sb.NodeID, epoch
		}
		sig, err := authz.Sign(priv, g)
		if err != nil {
			t.Fatal(err)
		}
		return g.ID, sig
	}
	dial := func(c *Client, epoch int64) (string, net.Conn) {
		t.Helper()
		if epoch > 0 && c.PeerKey() != compute.PeerKey() {
			t.Fatal("outbound identity changed")
		}
		id, g := signed(c.PeerKey(), epoch)
		conn, err := c.Connect(ctx, g)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		return id, conn
	}
	_, a := dial(mgmt, 0)
	checkEcho(t, a)
	first := compute.ClientForLease(exit.Address(), 1)
	defer first.Close()
	_, b := dial(first, 1)
	checkEcho(t, b)

	// Exercise both directions after the outbound peer is up. Previously
	// every management read here timed out while the creator kept echoing.
	done := make(chan error, 2)
	for _, conn := range []net.Conn{a, b} {
		go func() {
			for i := range 24 {
				if err := echoByte(conn, byte(i)); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Errorf("concurrent echo: %v", err)
		}
	}
	if t.Failed() {
		return
	}

	probe, stop := context.WithTimeout(ctx, 3*time.Second)
	status, err := first.ObservePath(probe)
	stop()
	if err != nil || status.Kind != protocol.TransportPathDERPRelay {
		t.Fatalf("expected relay-only creator path, got %s (%v)", status.Kind, err)
	}

	_, wrong := signed(mgmt.PeerKey(), 1)
	if c, err := first.Connect(ctx, wrong); err == nil {
		c.Close()
		t.Fatal("accepted another peer's signed grant")
	}
	other := compute.ClientForLease(exit.Address(), 1)
	defer other.Close()
	id, c := dial(other, 1)
	first.Close()
	checkClosed(t, b)
	checkEcho(t, c)
	checkEcho(t, a)
	exit.Revoke(id)
	checkClosed(t, c)
	_, old := dial(other, 1)
	checkEcho(t, old)
	// Simulate a restart with persisted keys and a renewed creator lease.
	address := exit.Address()
	exit.Close()
	restarted := start("creator")
	defer restarted.Close()
	if restarted.Address() != address {
		t.Fatal("creator identity changed after restart")
	}
	fresh := compute.ClientForLease(address, 2)
	defer fresh.Close()
	_, next := dial(fresh, 2)
	other.Close()
	checkEcho(t, next)
	checkEcho(t, a)
	stale := compute.ClientForLease(address, 1)
	defer stale.Close()
	_, g := signed(compute.PeerKey(), 1)
	if c, err := stale.Connect(ctx, g); err == nil {
		c.Close()
		t.Fatal("replaced live peer with older lease")
	}
	fresh.Close()
	checkClosed(t, next)
	checkEcho(t, a)
}

func echoByte(c net.Conn, want byte) error {
	if err := c.SetDeadline(time.Now().Add(2500 * time.Millisecond)); err != nil {
		return err
	}
	if _, err := c.Write([]byte{want}); err != nil {
		return err
	}
	var got [1]byte
	if _, err := io.ReadFull(c, got[:]); err != nil {
		return err
	}
	if got[0] != want {
		return errors.New("wrong echo")
	}
	return nil
}

func checkEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := echoByte(c, 'x'); err != nil {
		t.Fatal(err)
	}
}

func checkClosed(t *testing.T, c net.Conn) {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(time.Second))
	var buf [1]byte
	if n, err := c.Read(buf[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) >= time.Second {
		t.Fatalf("stream did not close within one second: %v", err)
	}
}

func TestTransportDiscoMatchesTailcat(t *testing.T) {
	k := tailcat.NewPrivateKey()
	if nodeDisco(k.Private).Public() != tailcat.DiscoPublicForNode(k.Private).DiscoPublic {
		t.Fatal("incompatible path discovery key")
	}
}
