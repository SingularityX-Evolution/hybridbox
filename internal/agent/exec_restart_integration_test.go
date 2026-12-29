//go:build integration

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// The grant acquisition window is exercised separately against the real
// control handler. Here the signed probe precedes the local boot observation.
func TestRestartExecOrders(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	t.Cleanup(netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, cfg transport.Config) *transport.Server {
		cfg.Region, cfg.KeyPath, cfg.GrantPublicKey = relay.Region, filepath.Join(t.TempDir(), "peer"), pub
		s, err := transport.NewServer(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close(); s.WaitHandlers() })
		go func() { _ = s.Run(ctx) }()
		return s
	}
	exit := start(t, transport.Config{NodeID: "creator", Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
		return protocol.Sandbox{ID: "sbx-test", Project: "poc", NodeID: "node-test", Generation: 1, Desired: "running", NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator"}}, protocol.Service{}, nil
	}, Authorize: func(context.Context, protocol.Grant) error { return nil }, Egress: func(_ context.Context, _ protocol.Sandbox, _ protocol.Grant, c net.Conn) error {
		_, err := io.Copy(c, c)
		return err
	}})
	for _, order := range []string{"early_inbound", "outbound_first", "parallel", "early_no_outbound", "inbound_first", "stable_no_outbound", "revoke", "wrong_generation", "disconnect"} {
		t.Run(order, func(t *testing.T) {
			a, _, _, cmd := fixture(t)
			b := cmd.Sandbox
			b.Readiness, b.Observed, b.BootID = "ready", "running", "boot-one"
			a.desired.Sandboxes = []protocol.Sandbox{b}
			a.desired.Commands = nil
			pending := make(chan struct{}, 1)
			var dispatch atomic.Int32
			entered := make(chan struct{})
			compute := start(t, transport.Config{NodeID: b.NodeID, Lookup: func(ctx context.Context, id, service string) (protocol.Sandbox, protocol.Service, error) {
				sb, svc, err := a.lookup(ctx, id, service)
				if errors.Is(err, transport.ErrReconcilePending) {
					select {
					case pending <- struct{}{}:
					default:
					}
				}
				return sb, svc, err
			}, Authorize: a.authorize, Exec: func(ctx context.Context, _ protocol.Sandbox, _ protocol.ExecRequest) (protocol.ExecResult, error) {
				if dispatch.Add(1) == 1 {
					close(entered)
				}
				if order == "disconnect" {
					<-ctx.Done()
					return protocol.ExecResult{}, ctx.Err()
				}
				return protocol.ExecResult{State: "completed"}, nil
			}})
			cli := transport.NewClient(compute.Address())
			defer cli.Close()
			sign := func(g protocol.Grant) protocol.SignedGrant {
				g.IssuedAt = time.Now()
				g.ExpiresAt = g.IssuedAt.Add(15 * time.Second)
				signed, err := authz.Sign(priv, g)
				if err != nil {
					t.Fatal(err)
				}
				return signed
			}
			base := protocol.Grant{ID: protocol.NewID("probe"), Actor: b.Owner, Project: b.Project, TargetNodeID: b.NodeID, SourcePeerKey: cli.PeerKey(), TargetLeaseEpoch: 1, Action: "node-probe", ProbeNonce: protocol.NewID("nonce")}
			if result, err := cli.Probe(ctx, sign(base)); err != nil || result.Path == nil || result.Path.HomeDERP != 1 {
				t.Fatalf("probe: %v", err)
			}
			base.ID, base.Action, base.ProbeNonce, base.TargetSandboxID, base.TargetGeneration = protocol.NewID("exec"), "exec", "", b.ID, b.Generation
			if order == "wrong_generation" {
				base.TargetGeneration++
			}
			signed := sign(base)
			outbound := func() {
				out := compute.ClientForLease(exit.Address(), 1)
				defer out.Close()
				g := base
				g.Action, g.ID, g.SourceNodeID, g.SourcePeerKey, g.TargetNodeID = "egress", protocol.NewID("grant"), b.NodeID, out.PeerKey(), "creator"
				c, err := out.Connect(ctx, sign(g))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if _, err = c.Write([]byte{7}); err != nil {
					t.Fatal(err)
				}
				var reply [1]byte
				if _, err = io.ReadFull(c, reply[:]); err != nil || reply[0] != 7 {
					t.Fatal("outbound echo failed")
				}
			}
			ready := func() { a.observe(b, protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}) }
			if order == "outbound_first" {
				outbound()
			}
			if order == "stable_no_outbound" || order == "disconnect" || order == "outbound_first" {
				ready()
			}
			call, stop := context.WithTimeout(ctx, 9*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() { _, err := cli.Exec(call, signed, protocol.ExecRequest{Argv: []string{"true"}}); done <- err }()
			if order == "parallel" {
				outbound()
			}
			if order != "stable_no_outbound" && order != "outbound_first" && order != "disconnect" && order != "wrong_generation" {
				select {
				case <-pending:
				case <-call.Done():
					t.Fatal("no early lookup")
				}
				if dispatch.Load() != 0 {
					t.Fatal("premature dispatch")
				}
				if order == "revoke" {
					compute.Revoke(base.ID)
				} else {
					if order == "inbound_first" {
						outbound()
					}
					ready()
				}
			}
			if order == "disconnect" {
				select {
				case <-entered:
					stop()
				case <-call.Done():
					t.Fatal("no dispatch")
				}
			}
			err := <-done
			if order == "revoke" || order == "wrong_generation" {
				if err == nil || errors.Is(err, transport.ErrExecNotReady) || dispatch.Load() != 0 {
					t.Fatal("hard denial became retryable or dispatched")
				}
				return
			}
			if order == "disconnect" {
				var e *transport.ExecError
				if !errors.As(err, &e) || dispatch.Load() != 1 {
					t.Fatal("lost unknown outcome")
				}
				return
			}
			if err != nil || dispatch.Load() != 1 {
				t.Fatalf("exec %v dispatch=%d", err, dispatch.Load())
			}
			if order == "early_inbound" {
				outbound()
			}
		})
	}
}
