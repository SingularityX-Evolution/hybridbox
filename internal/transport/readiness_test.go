package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestExecReadinessDeadlineAndLeaseFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := testState()
		s := policyServer(b)
		g := testGrant()
		g.Action, g.ServiceID, g.TargetLeaseEpoch = "exec", "", 7
		s.cfg.Lookup = func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, &PendingSnapshot{Project: b.Project, Epoch: 7}
		}
		start := time.Now()
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); !errors.Is(err, ErrExecNotReady) || time.Since(start) != 5*time.Second {
			t.Fatal("missing bounded wait")
		}
		g.TargetLeaseEpoch++
		start = time.Now()
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); err == nil || errors.Is(err, ErrExecNotReady) || time.Since(start) != 0 {
			t.Fatal("lease denial waited")
		}
		s.cfg.Lookup = func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return b, protocol.Service{}, ErrReconcilePending
		}
		s.cfg.Authorize = func(context.Context, protocol.Grant) error { return errors.New("revoked") }
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); err == nil || errors.Is(err, ErrExecNotReady) || time.Since(start) != 0 {
			t.Fatal("revocation waited")
		}
	})
}

// Deliver the length immediately, then finish the signed header after 10.5s.
// The original 15s read deadline falls inside the 5s readiness window.
func TestExecSlowHeader(t *testing.T) {
	for _, mode := range []string{"ready", "pending", "denied", "disconnect", "unread", "short_grant"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkSlowExecHeader(t, mode) })
		})
	}
}

func checkSlowExecHeader(t *testing.T, mode string) {
	start := time.Now()
	sb := testState()
	s := policyServer(sb)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.GrantPublicKey = pub
	g := testGrant()
	g.Action, g.ServiceID, g.IssuedAt = "exec", "", start
	if mode == "short_grant" {
		g.ExpiresAt = start.Add(17 * time.Second)
	}
	signed, err := authz.Sign(key, g)
	if err != nil {
		t.Fatal(err)
	}
	const readyAt = 15100 * time.Millisecond
	s.cfg.Lookup = func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
		if time.Since(start) >= readyAt {
			switch mode {
			case "ready":
				return sb, protocol.Service{}, nil
			case "denied":
				return sb, protocol.Service{}, errors.New("revoked")
			}
		}
		return sb, protocol.Service{}, ErrReconcilePending
	}
	calls := 0
	s.cfg.Exec = func(ctx context.Context, _ protocol.Sandbox, _ protocol.ExecRequest) (protocol.ExecResult, error) {
		calls++
		return protocol.ExecResult{State: "completed"}, ctx.Err()
	}
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleWithPeer(t.Context(), server, g.SourcePeerKey)
	}()
	var frame bytes.Buffer
	h := protocol.ConnectHeader{Grant: signed, Exec: &protocol.ExecRequest{Argv: []string{"cat"}, Stdin: []byte("input")}}
	if err := writeFrame(&frame, h); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(frame.Next(4)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10500 * time.Millisecond)
	if _, err := client.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}
	var r response
	switch mode {
	case "disconnect":
		synctest.Wait()
		client.Close()
	case "unread", "short_grant":
		// A client that never reads its rejection must be released.
	default:
		if err := readFrame(client, &r); err != nil {
			t.Fatalf("lost response at %v: %v", time.Since(start), err)
		}
	}
	<-done
	elapsed := time.Since(start)
	if mode == "ready" {
		if elapsed != readyAt || calls != 1 || r.Result == nil || r.Result.State != "completed" {
			t.Fatalf("exec at %v: calls=%d response=%+v", elapsed, calls, r)
		}
		return
	}
	if calls != 0 {
		t.Fatal("unexpected dispatch")
	}
	switch mode {
	case "pending":
		if elapsed != 15500*time.Millisecond || r.Error != "transient_not_ready" || r.Dispatched == nil || *r.Dispatched || r.Denied || r.Result != nil {
			t.Fatalf("lost non-dispatch proof: %+v at %v", r, elapsed)
		}
	case "denied":
		if elapsed != readyAt || !r.Denied || r.Dispatched != nil {
			t.Fatalf("expected hard denial: %+v at %v", r, elapsed)
		}
	case "disconnect":
		if elapsed != 10500*time.Millisecond {
			t.Fatalf("EOF did not cancel wait immediately: %v", elapsed)
		}
	case "unread", "short_grant":
		want := minTime(g.ExpiresAt, start.Add(25500*time.Millisecond))
		if !time.Now().Equal(want) {
			t.Fatalf("wrong rejection write deadline: %v", elapsed)
		}
	}
}
