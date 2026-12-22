package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func renewableTerminal(t *testing.T, ttl, idle time.Duration) (*Server, *TerminalStream, protocol.Grant, ed25519.PrivateKey, *atomic.Int64) {
	t.Helper()
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	g := testGrant()
	g.Action, g.ServiceID = "exec", ""
	g.IssuedAt = time.Now().UTC()
	g.ExpiresAt = g.IssuedAt.Add(ttl)
	a, b := net.Pipe()
	s := policyServer(testState())
	s.cfg.GrantPublicKey = pub
	var shells atomic.Int64
	s.cfg.Terminal = func(ctx context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
		shells.Add(1)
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
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.active[a] = g
	go func() {
		defer a.Close()
		s.serveAuthorizedTerminal(ctx, a, testState(), protocol.TerminalRequest{Cols: 80, Rows: 24}, g, g.SourcePeerKey, idle)
	}()
	t.Cleanup(func() { cancel(); a.Close(); b.Close() })
	var accepted response
	if err := readFrame(b, &accepted); err != nil || !accepted.OK || !accepted.TerminalRenewal {
		t.Fatalf("renewal handshake: %+v, %v", accepted, err)
	}
	stream := &TerminalStream{conn: b, grant: g, renewable: accepted.TerminalRenewal, done: make(chan struct{})}
	return s, stream, g, private, &shells
}

func signedRenewal(t *testing.T, private ed25519.PrivateKey, original protocol.Grant, ttl time.Duration) protocol.SignedGrant {
	t.Helper()
	original.IssuedAt = time.Now().UTC()
	original.ExpiresAt = original.IssuedAt.Add(ttl)
	original.PolicyRevision++
	signed, err := authz.Sign(private, original)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestTerminalRenewsSameShellAndStillExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, stream, g, private, shells := renewableTerminal(t, 300*time.Millisecond, time.Second)
		if !stream.Renewable() {
			t.Fatal("capability missing")
		}
		// A later expiry alone cannot renew a grant issued in the same tick.
		const ttl = 700 * time.Millisecond
		if err := stream.Renew(signedRenewal(t, private, g, ttl)); err == nil {
			t.Fatal("same-tick renewal accepted")
		}
		time.Sleep(time.Nanosecond)
		expires := time.Now().Add(ttl)
		if err := stream.Renew(signedRenewal(t, private, g, ttl)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(g.ExpiresAt))
		if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("same shell")}); err != nil {
			t.Fatal(err)
		}
		if m, err := stream.Receive(); err != nil || string(m.Data) != "same shell" || shells.Load() != 1 {
			t.Fatalf("renewed shell = %+v, %v; shells = %d", m, err, shells.Load())
		}
		// Observe the node closing the stream, not the client's own deadline.
		if err := stream.conn.SetReadDeadline(expires.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Receive(); !errors.Is(err, io.EOF) || !time.Now().Equal(expires) {
			t.Fatalf("expected EOF at renewed expiry, got %v at offset %s", err, time.Since(expires))
		}
	})
}

func TestTerminalRenewalRejectsScopeSignatureAndRevocation(t *testing.T) {
	for _, mode := range []string{"scope", "signature", "replay", "same-issue", "same-expiry", "revoked", "policy", "expired", "slow-policy"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, stream, g, private, _ := renewableTerminal(t, 250*time.Millisecond, time.Second)
				if mode != "same-issue" {
					time.Sleep(time.Nanosecond)
				}
				next := g
				if mode == "scope" {
					next.Actor = "another-user"
				}
				ttl := time.Second
				if mode == "same-expiry" {
					ttl = time.Until(g.ExpiresAt)
				}
				signed := signedRenewal(t, private, next, ttl)
				switch mode {
				case "signature":
					signed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
				case "replay":
					signed, _ = authz.Sign(private, g)
				case "revoked":
					s.Revoke(g.ID)
				case "policy":
					s.cfg.Authorize = func(context.Context, protocol.Grant) error { return errors.New("denied") }
				case "expired":
					time.Sleep(time.Until(g.ExpiresAt))
				case "slow-policy":
					s.cfg.Authorize = func(context.Context, protocol.Grant) error {
						time.Sleep(time.Until(g.ExpiresAt))
						return nil
					}
				}
				// Bypass client validation to exercise node authorization directly.
				wantClose := time.Now()
				if mode == "slow-policy" {
					wantClose = g.ExpiresAt
				}
				if err := writeFrame(stream.conn, terminalControl{Type: "renew", Grant: &signed}); err != nil && mode != "revoked" && mode != "expired" {
					t.Fatal(err)
				}
				if _, err := stream.Receive(); !errors.Is(err, io.EOF) || !time.Now().Equal(wantClose) {
					t.Fatalf("expected EOF at rejection, got %v at offset %s", err, time.Since(wantClose))
				}
			})
		})
	}
}

func TestTerminalIdleIgnoresRenewalAndResize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const idle = 120 * time.Millisecond
		_, stream, g, private, _ := renewableTerminal(t, time.Second, idle)
		started := time.Now()
		for i := 0; i < 3; i++ {
			// Advance before every issuance, including the first renewal.
			time.Sleep(25 * time.Millisecond)
			if err := stream.Send(protocol.TerminalMessage{Type: "resize", Cols: 100, Rows: 30}); err != nil {
				t.Fatal(err)
			}
			if err := stream.Renew(signedRenewal(t, private, g, 2*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := stream.Receive(); !errors.Is(err, io.EOF) || time.Since(started) != idle {
			t.Fatalf("expected EOF at idle deadline, got %v after %s", err, time.Since(started))
		}
	})
}

func TestTerminalInputAndOutputKeepSessionActive(t *testing.T) {
	_, stream, _, _, shells := renewableTerminal(t, 2*time.Second, 150*time.Millisecond)
	for i := 0; i < 6; i++ {
		if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("active")}); err != nil {
			t.Fatal(err)
		}
		if m, err := stream.Receive(); err != nil || string(m.Data) != "active" {
			t.Fatalf("%+v %v", m, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if shells.Load() != 1 {
		t.Fatal("shell restarted")
	}
	if _, err := stream.Receive(); err == nil {
		t.Fatal("silent session did not become idle")
	}
}

func TestMaintainTerminalAuthorizationRetriesThenClosesOnDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, stream, g, private, _ := renewableTerminal(t, 300*time.Millisecond, 2*time.Second)
		initial, _ := authz.Sign(private, g)
		var calls int
		err := MaintainTerminalAuthorization(context.Background(), stream, initial, func(context.Context) (protocol.SignedGrant, error) {
			calls++
			if calls == 1 {
				return protocol.SignedGrant{}, errors.New("temporary outage")
			}
			if calls == 2 {
				return signedRenewal(t, private, g, 500*time.Millisecond), nil
			}
			return protocol.SignedGrant{}, ErrTerminalAuthorizationDenied
		})
		if !errors.Is(err, ErrTerminalAuthorizationDenied) || calls != 3 {
			t.Fatalf("calls=%d, err=%v", calls, err)
		}
		if _, err := stream.Receive(); err == nil {
			t.Fatal("denied terminal not closed")
		}
	})
}

func TestTerminalIdleRequiresOnlyInputOrOnlyOutput(t *testing.T) {
	for _, direction := range []string{"input", "output"} {
		t.Run(direction, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				_ = b.SetDeadline(time.Now().Add(2 * time.Second))
				server := &Server{cfg: Config{Terminal: func(ctx context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
					for i := 0; i < 6; i++ {
						var err error
						if direction == "input" {
							_, err = receive()
						} else {
							err = send(protocol.TerminalMessage{Type: "output", Data: []byte("activity")})
							time.Sleep(40 * time.Millisecond)
						}
						if err != nil {
							return protocol.ExecResult{}, err
						}
					}
					<-ctx.Done()
					return protocol.ExecResult{}, ctx.Err()
				}}}
				start := time.Now()
				go server.serveTerminalSession(context.Background(), a, protocol.Sandbox{}, protocol.TerminalRequest{Cols: 80, Rows: 24}, nil, 120*time.Millisecond)
				var accepted response
				if err := readFrame(b, &accepted); err != nil {
					t.Fatal(err)
				}
				stream := &TerminalStream{conn: b}
				for i := 0; i < 6; i++ {
					if direction == "input" {
						if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("activity")}); err != nil {
							t.Fatal(err)
						}
						time.Sleep(40 * time.Millisecond)
					} else if m, err := stream.Receive(); err != nil || string(m.Data) != "activity" {
						t.Fatalf("%+v %v", m, err)
					}
				}
				// Both directions span more than one idle interval. Only the
				// peer closing at the last activity deadline counts as expiry.
				if m, err := stream.Receive(); !errors.Is(err, io.EOF) {
					t.Fatalf("silent session: got %+v, %v, want EOF", m, err)
				}
				if elapsed := time.Since(start); elapsed != 5*40*time.Millisecond+120*time.Millisecond {
					t.Fatalf("unexpected idle disconnect at %s", elapsed)
				}
			})
		})
	}
}

func TestMaintainTerminalAuthorizationRetriesTimeoutWithoutOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, stream, g, private, _ := renewableTerminal(t, 450*time.Millisecond, 2*time.Second)
		initial, _ := authz.Sign(private, g)
		var calls, running atomic.Int64
		err := maintainTerminalAuthorization(context.Background(), stream, initial, func(ctx context.Context) (protocol.SignedGrant, error) {
			if running.Add(1) != 1 {
				t.Error("concurrent renewal callbacks")
			}
			defer running.Add(-1)
			switch calls.Add(1) {
			case 1:
				<-ctx.Done()
				return protocol.SignedGrant{}, ctx.Err()
			case 2:
				return signedRenewal(t, private, g, 300*time.Millisecond), nil
			default:
				return protocol.SignedGrant{}, ErrTerminalAuthorizationDenied
			}
		}, 25*time.Millisecond)
		if !errors.Is(err, ErrTerminalAuthorizationDenied) || calls.Load() != 3 {
			t.Fatalf("calls=%d err=%v", calls.Load(), err)
		}
	})
}

func TestMaintainTerminalAuthorizationBoundsUncooperativeCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, stream, g, private, _ := renewableTerminal(t, 200*time.Millisecond, time.Second)
		initial, _ := authz.Sign(private, g)
		release := make(chan struct{})
		defer close(release)
		var calls atomic.Int64
		started := time.Now()
		err := maintainTerminalAuthorization(context.Background(), stream, initial, func(context.Context) (protocol.SignedGrant, error) {
			calls.Add(1)
			<-release
			return protocol.SignedGrant{}, errors.New("late result")
		}, 10*time.Millisecond)
		if err == nil || calls.Load() != 1 || time.Since(started) > 500*time.Millisecond {
			t.Fatalf("calls=%d elapsed=%s err=%v", calls.Load(), time.Since(started), err)
		}
	})
}

func TestMaintainTerminalAuthorizationClosesBlockedWriteOnCancel(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := testGrant()
	g.Action, g.ServiceID = "exec", ""
	g.IssuedAt = time.Now().UTC()
	g.ExpiresAt = g.IssuedAt.Add(300 * time.Millisecond)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	initial, _ := authz.Sign(private, g)
	stream := &TerminalStream{conn: a, grant: g, renewable: true, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- MaintainTerminalAuthorization(ctx, stream, initial, func(context.Context) (protocol.SignedGrant, error) {
			close(called)
			return signedRenewal(t, private, g, time.Second), nil
		})
	}()
	<-called
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancellation accepted")
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("renewal write ignored cancellation")
	}
}

func TestMaintainTerminalAuthorizationRejectsUnsupportedAndChangedLease(t *testing.T) {
	for _, mode := range []string{"unsupported", "scope", "expired", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			_, stream, g, private, _ := renewableTerminal(t, 200*time.Millisecond, time.Second)
			initial, _ := authz.Sign(private, g)
			if mode == "unsupported" {
				stream.renewable = false
			}
			err := MaintainTerminalAuthorization(context.Background(), stream, initial, func(context.Context) (protocol.SignedGrant, error) {
				next := g
				if mode == "scope" {
					next.ID = "grant-other"
				}
				if mode == "expired" {
					next.IssuedAt = time.Now().Add(-time.Second).UTC()
					next.ExpiresAt = next.IssuedAt.Add(100 * time.Millisecond)
					return authz.Sign(private, next)
				}
				signed := signedRenewal(t, private, next, time.Second)
				if mode == "oversized" {
					signed.Payload = string(make([]byte, 20000))
				}
				return signed, nil
			})
			if err == nil {
				t.Fatal("invalid renewal allowed")
			}
			if _, err := stream.Receive(); err == nil {
				t.Fatal("terminal not closed")
			}
		})
	}
}

// The two deadlines on a duplex connection need not wake at the same time.
// Reproduce the case where the reader times out before writes are blocked.
func TestTerminalReadTimeoutCannotEmitLateExit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := b.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	readErr := make(chan error, 1)
	server := &Server{cfg: Config{Terminal: func(_ context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), _ func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
		if err := a.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			readErr <- err
			return protocol.ExecResult{}, err
		}
		_, err := receive()
		readErr <- err
		return protocol.ExecResult{}, err
	}}}
	go func() {
		defer a.Close()
		server.serveTerminal(context.Background(), a, protocol.Sandbox{}, protocol.TerminalRequest{Cols: 80, Rows: 24})
	}()
	var accepted response
	if err := readFrame(b, &accepted); err != nil || !accepted.OK {
		t.Fatalf("handshake: %+v, %v", accepted, err)
	}
	var message protocol.TerminalMessage
	err := readTerminalFrame(b, &message)
	if timeout := <-readErr; !errors.Is(timeout, os.ErrDeadlineExceeded) {
		t.Fatalf("expected a server read timeout, got %v", timeout)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected closed terminal after deadline, received frame %+v, err %v", message, err)
	}
}
