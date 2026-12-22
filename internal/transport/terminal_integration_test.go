//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

func TestRealTailcatTerminalExpiryRevocationAndGeneration(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	var generation atomic.Int64
	generation.Store(2)
	server, err := NewServer(ctx, Config{NodeID: "node-target", KeyPath: filepath.Join(t.TempDir(), "key.json"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			sb := testState()
			sb.Generation = generation.Load()
			return sb, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
		Terminal: func(ctx context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
			if err := send(protocol.TerminalMessage{Type: "ready"}); err != nil {
				return protocol.ExecResult{}, err
			}
			<-ctx.Done()
			return protocol.ExecResult{State: "unknown", ExitCode: -1}, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()
	for _, mode := range []string{"revocation", "generation", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			generation.Store(2)
			client := NewClient(server.Address())
			defer client.Close()
			grant := testGrant()
			grant.ID = "grant-" + mode
			grant.Action = "exec"
			grant.ServiceID = ""
			grant.SourcePeerKey = client.PeerKey()
			grant.IssuedAt = time.Now().UTC()
			grant.ExpiresAt = grant.IssuedAt.Add(10 * time.Second)
			if mode == "expiry" {
				grant.ExpiresAt = grant.IssuedAt.Add(2 * time.Second)
			}
			signed, err := authz.Sign(private, grant)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := client.Terminal(ctx, signed, protocol.TerminalRequest{Cols: 80, Rows: 24})
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if m, err := stream.Receive(); err != nil || m.Type != "ready" {
				t.Fatalf("%+v %v", m, err)
			}
			if mode == "revocation" {
				server.Revoke(grant.ID)
			}
			if mode == "generation" {
				generation.Store(3)
			}
			closed := make(chan error, 1)
			go func() { _, err := stream.Receive(); closed <- err }()
			select {
			case err := <-closed:
				if err == nil {
					t.Fatal("terminal remained authorized")
				}
			case <-time.After(4 * time.Second):
				t.Fatal("terminal was not closed")
			}
			if _, err := client.Terminal(ctx, signed, protocol.TerminalRequest{Cols: 80, Rows: 24}); err == nil {
				t.Fatal("invalidated terminal readmitted")
			}
		})
	}
}

func TestRealTailcatTerminalRenewalPreservesShellAndRevocation(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	var shells atomic.Int64
	server, err := NewServer(ctx, Config{NodeID: "node-target", KeyPath: filepath.Join(t.TempDir(), "key.json"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return testState(), protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
		Terminal: func(ctx context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
			shells.Add(1)
			if err := send(protocol.TerminalMessage{Type: "ready"}); err != nil {
				return protocol.ExecResult{}, err
			}
			for {
				m, err := receive()
				if err != nil {
					return protocol.ExecResult{}, err
				}
				if m.Type == "input" {
					if err := send(protocol.TerminalMessage{Type: "output", Data: m.Data}); err != nil {
						return protocol.ExecResult{}, err
					}
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()
	for _, mode := range []string{"expiry", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			client := NewClient(server.Address())
			defer client.Close()
			g := testGrant()
			g.ID = "grant-renew-" + mode
			g.Action, g.ServiceID = "exec", ""
			g.SourcePeerKey = client.PeerKey()
			// The real handshake may finish in the same clock tick as setup.
			now := time.Now().UTC()
			g.IssuedAt = now.Add(-time.Second)
			g.ExpiresAt = now.Add(1500 * time.Millisecond)
			signed, err := authz.Sign(private, g)
			if err != nil {
				t.Fatal(err)
			}
			before := shells.Load()
			stream, err := client.Terminal(ctx, signed, protocol.TerminalRequest{Cols: 80, Rows: 24})
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if !stream.Renewable() {
				t.Fatal("node did not advertise renewal")
			}
			if m, err := stream.Receive(); err != nil || m.Type != "ready" {
				t.Fatalf("%+v %v", m, err)
			}
			if err := stream.Renew(signedRenewal(t, private, g, 3*time.Second)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Until(g.ExpiresAt) + 100*time.Millisecond)
			if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("same connection")}); err != nil {
				t.Fatal(err)
			}
			if m, err := stream.Receive(); err != nil || string(m.Data) != "same connection" {
				t.Fatalf("renewed output %+v %v", m, err)
			}
			if mode == "revoke" {
				if err := stream.Renew(signedRenewal(t, private, g, 3*time.Second)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(1500 * time.Millisecond)
				if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("still same shell")}); err != nil {
					t.Fatal(err)
				}
				if m, err := stream.Receive(); err != nil || string(m.Data) != "still same shell" {
					t.Fatalf("second renewal output %+v %v", m, err)
				}
				server.Revoke(g.ID)
			}
			if shells.Load() != before+1 {
				t.Fatalf("renewal started another shell: %d -> %d", before, shells.Load())
			}
			if _, err := stream.Receive(); err == nil {
				t.Fatal("terminal survived expiry/revoke")
			}
		})
	}
}
