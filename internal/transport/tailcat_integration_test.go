//go:build integration

package transport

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
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

// This test exercises real WireGuard/tailcat streams and authenticated PeerEnv
// through an ephemeral loopback DERP/STUN server. It creates no VMs and uses no
// public relay; it does not count as cross-NAT or three-node acceptance.
func TestRealTailcatAuthorizationAndRevocation(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sb := testState()
	var sourceAllowed atomic.Bool
	var targetRevoked atomic.Bool
	sourceAllowed.Store(true)
	server, err := NewServer(ctx, Config{NodeID: sb.NodeID, KeyPath: filepath.Join(t.TempDir(), "key.json"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			current := sb
			current.AccessRevoked = targetRevoked.Load()
			return current, protocol.Service{ID: "service-a", SandboxID: sb.ID, Project: sb.Project, Port: 8000}, nil
		},
		Authorize: func(_ context.Context, g protocol.Grant) error {
			if g.LinkID != "" && (!sourceAllowed.Load() || g.LinkID != "link-a" || g.SourceNodeID != "node-source" || g.SourceSandboxID != "sbx-source" || g.SourceGeneration != 7) {
				return errors.New("source link binding revoked or mismatched")
			}
			return nil
		},
		Exec: func(context.Context, protocol.Sandbox, protocol.ExecRequest) (protocol.ExecResult, error) {
			return protocol.ExecResult{State: "completed", ExitCode: 0, Stdout: []byte("authorized")}, nil
		},
		Dial: func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()
	client := NewClient(server.Address())
	defer client.Close()
	grant := testGrant()
	grant.SourcePeerKey = client.PeerKey()
	grant.IssuedAt = time.Now().UTC()
	grant.ExpiresAt = grant.IssuedAt.Add(time.Minute)
	signed, err := authz.Sign(private, grant)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.Connect(ctx, signed)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo %q %v", buf, err)
	}
	wrong := NewClient(server.Address())
	defer wrong.Close()
	if _, err = wrong.Connect(ctx, signed); err == nil {
		t.Fatal("grant for another authenticated peer accepted")
	}
	for name, change := range map[string]func(*protocol.Grant){
		"service":    func(g *protocol.Grant) { g.ServiceID = "service-other" },
		"generation": func(g *protocol.Grant) { g.TargetGeneration++ },
		"target":     func(g *protocol.Grant) { g.TargetSandboxID = "sbx-other" },
		"project":    func(g *protocol.Grant) { g.Project = "other" },
		"expired": func(g *protocol.Grant) {
			g.IssuedAt = time.Now().Add(-2 * time.Minute)
			g.ExpiresAt = time.Now().Add(-time.Minute)
		},
	} {
		t.Run("signed wrong "+name, func(t *testing.T) {
			bad := grant
			bad.ID = "grant-bad-" + name
			change(&bad)
			denied, e := authz.Sign(private, bad)
			if e != nil {
				t.Fatal(e)
			}
			if c, e := client.Connect(ctx, denied); e == nil {
				c.Close()
				t.Fatal("invalid signed grant accepted")
			}
		})
	}
	// A link has a signed source identity in addition to its authenticated
	// transport peer. Rechecking that source closes already established flows.
	link := grant
	link.ID = "grant-link"
	link.LinkID = "link-a"
	link.SourceNodeID = "node-source"
	link.SourceSandboxID = "sbx-source"
	link.SourceGeneration = 7
	linkGrant, err := authz.Sign(private, link)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := client.Connect(ctx, linkGrant)
	if err != nil {
		t.Fatal(err)
	}
	defer linked.Close()
	for name, change := range map[string]func(*protocol.Grant){
		"source-node":       func(g *protocol.Grant) { g.SourceNodeID = "node-other" },
		"source-sandbox":    func(g *protocol.Grant) { g.SourceSandboxID = "sbx-other" },
		"source-generation": func(g *protocol.Grant) { g.SourceGeneration++ },
		"link":              func(g *protocol.Grant) { g.LinkID = "link-other" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := link
			bad.ID = "grant-bad-" + name
			change(&bad)
			denied, e := authz.Sign(private, bad)
			if e != nil {
				t.Fatal(e)
			}
			if c, e := client.Connect(ctx, denied); e == nil {
				c.Close()
				t.Fatal("wrong source binding accepted")
			}
		})
	}
	sourceAllowed.Store(false)
	_ = linked.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = linked.Read(make([]byte, 1)); err == nil {
		t.Fatal("source revocation left existing link open")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("source revocation was not enforced on existing flow")
	}
	server.Revoke(grant.ID)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("revocation left stream open")
	}
	if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
		t.Fatal("revoked stream was not closed promptly")
	}
	execGrant := grant
	execGrant.ID = "grant-exec"
	execGrant.Action = "exec"
	execGrant.ServiceID = ""
	execSigned, err := authz.Sign(private, execGrant)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Exec(ctx, execSigned, protocol.ExecRequest{Argv: []string{"true"}})
	if err != nil || string(result.Stdout) != "authorized" {
		t.Fatalf("exec %v %v", result, err)
	}
	lease := grant
	lease.ID = "grant-short"
	lease.IssuedAt = time.Now().UTC()
	lease.ExpiresAt = lease.IssuedAt.Add(1500 * time.Millisecond)
	short, _ := authz.Sign(private, lease)
	leased, err := client.Connect(ctx, short)
	if err != nil {
		t.Fatal(err)
	}
	defer leased.Close()
	_ = leased.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = leased.Read(make([]byte, 1)); err == nil {
		t.Fatal("expired stream stayed open")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("expired stream not closed by server")
	}
	marked := grant
	marked.ID = "grant-access-marker"
	marked.IssuedAt = time.Now().UTC()
	marked.ExpiresAt = marked.IssuedAt.Add(time.Minute)
	markerGrant, err := authz.Sign(private, marked)
	if err != nil {
		t.Fatal(err)
	}
	markerConn, err := client.Connect(ctx, markerGrant)
	if err != nil {
		t.Fatal(err)
	}
	defer markerConn.Close()
	// Deliberately leave desired/observed/readiness untouched and do not call
	// Revoke: the resource marker alone must terminate an existing stream.
	targetRevoked.Store(true)
	_ = markerConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = markerConn.Read(make([]byte, 1)); err == nil {
		t.Fatal("access-revoked target left its existing flow open")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("access revocation marker was not enforced on existing flow")
	}
	if c, err := client.Connect(ctx, markerGrant); err == nil {
		c.Close()
		t.Fatal("access-revoked target admitted a new flow")
	}
}

// The execution callback models a non-idempotent guest command whose side effect
// has happened before its reply is lost. Only the backend callback is a fixture:
// cancellation closes a real authenticated tailcat stream, not a net.Pipe.
func TestRealTailcatExecDisconnectIsUnknownWithoutReplay(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sb := testState()
	var executions atomic.Int32
	started := make(chan struct{})
	stopped := make(chan struct{}, 2)
	server, err := NewServer(ctx, Config{
		NodeID: sb.NodeID, KeyPath: filepath.Join(t.TempDir(), "key.json"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return sb, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
		Exec: func(ctx context.Context, _ protocol.Sandbox, _ protocol.ExecRequest) (protocol.ExecResult, error) {
			// Commit the fixture side effect before announcing that execution began.
			if executions.Add(1) == 1 {
				close(started)
			}
			<-ctx.Done()
			stopped <- struct{}{}
			return protocol.ExecResult{}, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()
	client := NewClient(server.Address())
	defer client.Close()
	grant := testGrant()
	grant.ID = "grant-exec-disconnect"
	grant.SourcePeerKey = client.PeerKey()
	grant.Action = "exec"
	grant.ServiceID = ""
	grant.IssuedAt = time.Now().UTC()
	grant.ExpiresAt = grant.IssuedAt.Add(time.Minute)
	signed, err := authz.Sign(private, grant)
	if err != nil {
		t.Fatal(err)
	}
	execCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	type outcome struct {
		result protocol.ExecResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := client.Exec(execCtx, signed, protocol.ExecRequest{Argv: []string{"non-idempotent-fixture"}})
		done <- outcome{result, err}
	}()
	select {
	case <-started:
	case result := <-done:
		t.Fatalf("exec returned before backend execution began: %+v %v", result.result, result.err)
	case <-ctx.Done():
		t.Fatal("real tailcat execution did not reach backend")
	}
	// Close the actual foreground stream after its side effect. The execution
	// callback remains blocked until the server observes the resulting EOF.
	disconnect()
	select {
	case result := <-done:
		if result.err == nil || result.result.State != "unknown" || result.result.ExitCode != -1 {
			t.Fatalf("lost exec reply must be unknown: %+v %v", result.result, result.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disconnected foreground exec did not return promptly")
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not cancel execution after foreground disconnect")
	}
	deadline := time.Now().Add(3 * time.Second)
	for server.Active() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if server.Active() != 0 {
		t.Fatal("disconnected exec remained in active flow registry")
	}
	if count := executions.Load(); count != 1 {
		t.Fatalf("non-idempotent execution was replayed: %d side effects", count)
	}
	t.Log("real tailcat disconnect returned unknown, canceled the active execution, and preserved exactly one side effect")
}
