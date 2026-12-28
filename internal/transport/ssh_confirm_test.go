package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent/sshconfirm"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func testSSHPolicy(t *testing.T) SSHConfirmPolicy {
	t.Helper()
	t.Setenv("HBX_SSH_CONFIRM_TIMEOUT", "750ms")
	t.Setenv("HBX_SSH_CONFIRM_GRACE", "4s")
	t.Setenv("HBX_SSH_CONFIRM_COOLDOWN", "2s")
	p, err := sshconfirm.New()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type sshRig struct {
	t      *testing.T
	s      *Server
	g      protocol.Grant
	priv   ed25519.PrivateKey
	calls  atomic.Int32
	active atomic.Int32
}

func newSSHRig(t *testing.T, confirm func(context.Context, protocol.SSHConfirmRequest, int) (protocol.SSHConfirmReply, error)) *sshRig {
	t.Helper()
	s, g, key := skewFixture(t, protocol.ActionSSHTunnel)
	r := &sshRig{t: t, s: s, g: g, priv: key}
	s.cfg.SSHConfirmPolicy = testSSHPolicy(t)
	s.cfg.ConfirmSSH = func(ctx context.Context, q protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
		if r.active.Add(1) != 1 {
			t.Error("concurrent node probes")
		}
		defer r.active.Add(-1)
		return confirm(ctx, q, int(r.calls.Add(1)))
	}
	return r
}

func allowSSH(q protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
	res := protocol.SSHConfirmReply{Nonce: q.Nonce, Allowed: map[string]protocol.SSHPermit{}}
	for _, v := range q.Sessions {
		res.Allowed[v.SessionID] = protocol.SSHPermit{Projection: protocol.SSHProjection{SandboxID: "sbx-target", BootID: "boot-skew", Revision: 1, Slot: "slot-1", Digest: protocol.SSHDigest(nil)}}
	}
	return res, nil
}

func (r *sshRig) pipe(g protocol.Grant, id, peer string, status bool) net.Conn {
	r.t.Helper()
	s, c := net.Pipe()
	go r.s.handleWithPeer(r.t.Context(), s, peer)
	h := protocol.ConnectHeader{Grant: signPortForwardGrant(r.t, r.priv, g), StreamID: id}
	if status {
		h.StreamID = sshStatusRequest
		h.Renew = &protocol.StreamRenewal{StreamID: id}
	}
	if e := writeFrame(c, h); e != nil {
		r.t.Fatal(e)
	}
	return c
}

func (r *sshRig) open(g protocol.Grant) net.Conn {
	r.t.Helper()
	c := r.pipe(g, "stream-one", g.SourcePeerKey, false)
	var res response
	if e := readFrame(c, &res); e != nil || !res.OK {
		r.t.Fatalf("open %+v: %v", res, e)
	}
	return c
}

func (r *sshRig) rejected(g protocol.Grant, diagnosis string) {
	r.t.Helper()
	c := r.pipe(g, "stream-one", g.SourcePeerKey, false)
	defer c.Close()
	var res response
	if e := readFrame(c, &res); e != nil || res.OK || res.SSHStatus != diagnosis || diagnosis == "" && !res.Denied {
		r.t.Fatalf("new SSH admission response %+v: %v", res, e)
	}
}

func (r *sshRig) status(g protocol.Grant, id, peer string) string {
	r.t.Helper()
	c := r.pipe(g, id, peer, true)
	defer c.Close()
	var res response
	if e := readFrame(c, &res); e != nil || res.OK || res.StreamRenewal {
		r.t.Fatalf("status changed admission %+v %v", res, e)
	}
	return res.SSHStatus
}

func (r *sshRig) closed(c net.Conn, g protocol.Grant, want string) {
	r.t.Helper()
	defer c.Close()
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || err == nil {
		r.t.Fatalf("expected EOF, got %d %v", n, err)
	}
	if got := r.status(g, "stream-one", g.SourcePeerKey); got != want {
		r.t.Fatalf("status %q, want %q", got, want)
	}
}

func echoSSH(t *testing.T, c net.Conn) {
	t.Helper()
	// Includes bytes that could be mistaken for a transport frame.
	raw := "\x00\x00\x00\x07SSH-2.0"
	buf := make([]byte, len(raw))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != raw {
		t.Fatal("SSH payload changed", err)
	}
}

func TestSSHConfirmImmediateDenial(t *testing.T) {
	for _, mode := range []string{"missing", "401", "403", "404", "409", "invalid_grant", "malformed", "local", "event", "stop"} {
		for _, grace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/grace=%t", mode, grace), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					started, release := make(chan struct{}), make(chan struct{})
					r := newSSHRig(t, func(ctx context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
						if n == 1 {
							return allowSSH(q)
						}
						if grace && n == 2 {
							return protocol.SSHConfirmReply{}, context.DeadlineExceeded
						}
						close(started)
						if mode == "event" || mode == "stop" {
							<-ctx.Done()
							// A late allow must not resurrect a terminated guard.
							return allowSSH(q)
						}
						<-release
						switch mode {
						case "missing":
							return protocol.SSHConfirmReply{Nonce: q.Nonce}, nil
						case "malformed":
							return protocol.SSHConfirmReply{Nonce: "stale"}, nil
						case "local":
							return protocol.SSHConfirmReply{}, ErrSSHDenied
						case "invalid_grant":
							return protocol.SSHConfirmReply{}, &client.Error{Status: 503, Code: mode}
						}
						return protocol.SSHConfirmReply{}, &client.Error{Status: map[string]int{"401": 401, "403": 403, "404": 404, "409": 409}[mode]}
					})
					c := r.open(r.g)
					<-started
					calls := r.calls.Load()
					start := time.Now()
					switch mode {
					case "event":
						r.s.Revoke(r.g.ID)
					case "stop":
						r.s.CloseActiveStreams()
					default:
						close(release)
					}
					r.closed(c, r.g, sshDenied)
					synctest.Wait()
					if elapsed := time.Since(start); elapsed != 0 || r.calls.Load() != calls || r.active.Load() != 0 {
						t.Fatalf("late/crossed cancellation %v calls=%d", elapsed, r.calls.Load())
					}
					if mode != "stop" {
						r.rejected(r.g, "")
					}
					if grace && mode != "missing" && mode != "event" && mode != "stop" {
						r.s.mu.Lock()
						canProbe := r.s.cfg.SSHConfirmPolicy.AllowOpen(true)
						r.s.mu.Unlock()
						if canProbe {
							t.Fatal("node-level failure bypassed cooldown")
						}
					}
				})
			})
		}
	}
}

func TestSSHConfirmRetryRecovery(t *testing.T) {
	for _, failures := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(failures), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recovered := make(chan struct{})
				r := newSSHRig(t, func(ctx context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
					if n > 1 && n <= failures+1 {
						<-ctx.Done()
						return protocol.SSHConfirmReply{}, ctx.Err()
					}
					if n == failures+2 {
						close(recovered)
					}
					return allowSSH(q)
				})
				start := time.Now()
				c := r.open(r.g)
				defer c.Close()
				time.Sleep(time.Second)
				synctest.Wait()
				echoSSH(t, c)
				next := r.g
				next.ID = "grant-two"
				r.rejected(next, sshUnreachable)
				if r.calls.Load() != 2 {
					t.Fatal("degraded admission caused another request")
				}
				<-recovered
				synctest.Wait()
				if time.Since(start) >= 4*time.Second {
					t.Fatal("recovered after watchdog")
				}
				echoSSH(t, c)
				second := r.open(next)
				defer second.Close()
				echoSSH(t, second)
				time.Sleep(4 * time.Second)
				echoSSH(t, c)
			})
		})
	}
}

func TestSSHConfirmHardExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSSHRig(t, func(ctx context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
			if n == 1 {
				return allowSSH(q)
			}
			if n == 2 {
				return protocol.SSHConfirmReply{}, io.ErrUnexpectedEOF
			}
			<-ctx.Done()
			return allowSSH(q)
		})
		start := time.Now()
		r.g.ExpiresAt = start.Add(600 * time.Millisecond).UTC()
		c := r.open(r.g)
		defer c.Close()
		time.Sleep(599 * time.Millisecond)
		echoSSH(t, c)
		if n, e := c.Read(make([]byte, 1)); n != 0 || e == nil || time.Since(start) != 600*time.Millisecond {
			t.Fatalf("grant deadline moved: %v %v", time.Since(start), e)
		}
		synctest.Wait()
		if r.active.Load() != 0 || r.s.Active() != 0 {
			t.Fatal("expired stream still confirming")
		}
	})
}

func TestSSHConfirmStatusScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, _ int) (protocol.SSHConfirmReply, error) {
			return allowSSH(q)
		})
		c := r.open(r.g)
		r.s.Revoke(r.g.ID)
		r.closed(c, r.g, sshDenied)
		other := r.g
		other.ID = "grant-other"
		if r.status(other, "stream-one", r.g.SourcePeerKey) != "" || r.status(r.g, "stream-wrong", r.g.SourcePeerKey) != "" || r.status(r.g, "stream-one", "wrong-peer") != "" {
			t.Fatal("cross-scope diagnostic")
		}
		time.Sleep(11 * time.Second)
		if r.status(r.g, "stream-one", r.g.SourcePeerKey) != "" || r.calls.Load() != 1 {
			t.Fatal("stale status or query issued a confirm")
		}
		if !errors.Is(sshDiagnostic(sshDenied, nil), ErrSSHDenied) || !errors.Is(sshDiagnostic(sshUnreachable, nil), ErrSSHControlUnreachable) || sshDiagnostic("unknown", io.EOF) != io.EOF {
			t.Fatal("incorrect status mapping")
		}
	})
}

func TestSSHConfirmNodeBreaker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const count = 16
		var outage, probing atomic.Bool
		started, release := make(chan struct{}), make(chan struct{})
		r := newSSHRig(t, func(ctx context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
			if probing.Load() {
				if len(q.Sessions) != 1 || !q.Sessions[0].Open {
					t.Errorf("half-open probe fanout: %d", len(q.Sessions))
				}
				close(started)
				<-release
				return allowSSH(q)
			}
			if outage.Load() {
				if len(q.Sessions) != count && (len(q.Sessions) != 1 || !q.Sessions[0].Open) {
					t.Errorf("unexpected batch %d", len(q.Sessions))
				}
				return protocol.SSHConfirmReply{}, &client.Error{Status: 503}
			}
			return allowSSH(q)
		})
		var grants [count]protocol.Grant
		var conns [count]net.Conn
		for i := range count {
			g := r.g
			g.ID = fmt.Sprintf("grant-%d", i)
			grants[i] = g
			if i == 0 {
				conns[i] = r.open(g)
			} else {
				conns[i] = r.pipe(g, "stream-one", g.SourcePeerKey, false)
			}
		}
		synctest.Wait()
		for _, c := range conns[1:] {
			var res response
			if err := readFrame(c, &res); err != nil || !res.OK {
				t.Fatalf("initial fanout: %v %v", res, err)
			}
		}
		synctest.Wait()
		start := time.Now()
		outage.Store(true)
		time.Sleep(3999 * time.Millisecond)
		echoSSH(t, conns[0])
		r.rejected(r.g, sshUnreachable)
		for i, c := range conns {
			r.closed(c, grants[i], sshUnreachable)
		}
		synctest.Wait()
		n := r.calls.Load()
		if time.Since(start) != 4*time.Second || n > 13 || n < 5 || r.s.Active() != 0 {
			t.Fatalf("grace %v, calls %d, active %d", time.Since(start), n, r.s.Active())
		}
		time.Sleep(1999 * time.Millisecond)
		r.rejected(r.g, sshUnreachable)
		if r.calls.Load() != n {
			t.Fatal("probe while open")
		}
		time.Sleep(time.Millisecond)
		// A failed first probe must re-open without replaying Open.
		c := r.pipe(r.g, "stream-one", r.g.SourcePeerKey, false)
		r.closed(c, r.g, sshUnreachable)
		synctest.Wait()
		r.rejected(grants[0], sshUnreachable)
		if r.calls.Load() != n+1 {
			t.Fatal("retried single-use probe")
		}
		time.Sleep(2 * time.Second)
		outage.Store(false)
		probing.Store(true)
		probe := r.pipe(grants[0], "stream-one", r.g.SourcePeerKey, false)
		defer probe.Close()
		<-started
		// Keep all competing opens in flight while the one probe is blocked.
		for i := 1; i < count; i++ {
			conns[i] = r.pipe(grants[i], "stream-one", r.g.SourcePeerKey, false)
		}
		for _, c := range conns[1:] {
			var res response
			if err := readFrame(c, &res); err != nil || res.OK || res.SSHStatus != sshUnreachable {
				t.Fatalf("half-open admitted extra stream %v %v", res, err)
			}
			c.Close()
		}
		if r.calls.Load() != n+2 || r.active.Load() != 1 {
			t.Fatalf("probe storm: %d", r.calls.Load()-n)
		}
		probing.Store(false)
		close(release)
		var res response
		if e := readFrame(probe, &res); e != nil || !res.OK {
			t.Fatalf("probe failed %v %v", res, e)
		}
		echoSSH(t, probe)
		second := r.open(grants[1])
		defer second.Close()
		echoSSH(t, second)
	})
}

func TestSSHConfirmMixedBatch(t *testing.T) {
	for _, mode := range []string{"lost-open", "partial-denial"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
					res, _ := allowSSH(q)
					if n == 2 {
						if len(q.Sessions) != 2 {
							t.Errorf("expected mixed batch, got %d", len(q.Sessions))
						}
						if mode == "lost-open" {
							return protocol.SSHConfirmReply{}, io.EOF
						}
						for _, check := range q.Sessions {
							if !check.Open {
								delete(res.Allowed, check.SessionID)
							}
						}
					}
					if n > 2 {
						for _, check := range q.Sessions {
							if check.Open {
								t.Error("replayed initial open")
							}
						}
					}
					return res, nil
				})
				a := r.open(r.g)
				defer a.Close()
				next := r.g
				next.ID = "grant-new"
				b := r.pipe(next, "stream-one", next.SourcePeerKey, false)
				defer b.Close()
				if mode == "lost-open" {
					r.closed(b, next, sshUnreachable)
					echoSSH(t, a)
					time.Sleep(time.Second)
					echoSSH(t, a)
				} else {
					var res response
					if err := readFrame(b, &res); err != nil || !res.OK {
						t.Fatal(res, err)
					}
					r.closed(a, r.g, sshDenied)
					echoSSH(t, b)
					time.Sleep(time.Second)
					echoSSH(t, b)
				}
			})
		})
	}
}

func TestSSHConfirmRenewalCannotExtendGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
			if n == 1 {
				return allowSSH(q)
			}
			return protocol.SSHConfirmReply{}, context.DeadlineExceeded
		})
		start := time.Now()
		r.g.ExpiresAt = start.Add(2 * time.Second).UTC()
		c := r.open(r.g)
		defer c.Close()
		time.Sleep(time.Second)
		next := r.g
		next.IssuedAt = time.Now().UTC()
		next.ExpiresAt = next.IssuedAt.Add(time.Minute)
		if err := sendOOBRenewal(t.Context(), r.s, signPortForwardGrant(t, r.priv, next), next.SourcePeerKey, "stream-one"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2999 * time.Millisecond)
		echoSSH(t, c)
		r.closed(c, next, sshUnreachable)
		if time.Since(start) != 4*time.Second {
			t.Fatal("renewal moved grace boundary")
		}
	})
}

func TestSSHConfirmHealthyDenial(t *testing.T) {
	for _, phase := range []string{"grace", "half-open"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				failAt := 1
				if phase == "grace" {
					failAt = 2 // Establish the first stream before the outage.
				}
				r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
					switch n {
					case failAt:
						return protocol.SSHConfirmReply{}, &client.Error{Status: 503}
					case failAt + 1:
						return protocol.SSHConfirmReply{Nonce: q.Nonce}, nil
					default:
						return allowSSH(q)
					}
				})
				g := r.g
				if phase == "grace" {
					r.closed(r.open(g), g, sshDenied)
				} else {
					r.closed(r.pipe(g, "stream-one", g.SourcePeerKey, false), g, sshUnreachable)
					synctest.Wait()
					time.Sleep(2 * time.Second)
					g.ID = "grant-probe"
					r.closed(r.pipe(g, "stream-one", g.SourcePeerKey, false), g, sshDenied)
				}
				synctest.Wait()
				r.rejected(g, "")
				// A valid reply refuses the individual grant but proves that
				// the node can reach control, even when no session was allowed.
				r.s.mu.Lock()
				closed := r.s.cfg.SSHConfirmPolicy.AllowOpen(false)
				r.s.mu.Unlock()
				if !closed {
					t.Fatal("session denial left the breaker open or half-open")
				}
				start := time.Now()
				g.ID = "grant-next"
				c := r.open(g)
				defer c.Close()
				echoSSH(t, c)
				if time.Since(start) != 0 {
					t.Fatal("healthy response delayed the next grant")
				}
			})
		})
	}
}

func TestSSHConfirmIdleDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
			if n == 2 {
				return protocol.SSHConfirmReply{}, context.DeadlineExceeded
			}
			return allowSSH(q)
		})
		c := r.open(r.g)
		// Twenty milliseconds into the first backoff, before any jittered retry.
		time.Sleep(270 * time.Millisecond)
		r.s.Revoke(r.g.ID)
		r.closed(c, r.g, sshDenied)
		synctest.Wait()
		next := r.g
		next.ID = "grant-next"
		time.Sleep(2*time.Second - time.Nanosecond)
		r.rejected(next, sshUnreachable)
		if r.calls.Load() != 2 {
			t.Fatal("unexpected retry or early probe")
		}
		time.Sleep(time.Nanosecond)
		probe := r.open(next)
		defer probe.Close()
		echoSSH(t, probe)
	})
}

func TestSSHConfirmRevokedBeforeRegistration(t *testing.T) {
	for _, phase := range []string{"active", "guard"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, _ int) (protocol.SSHConfirmReply, error) {
					return allowSSH(q)
				})
				var c net.Conn
				if phase == "active" {
					// Revoke after validate has read the map, before publication.
					r.s.cfg.Authorize = func(context.Context, protocol.Grant) error {
						r.s.Revoke(r.g.ID)
						return nil
					}
					c = r.pipe(r.g, "stream-one", r.g.SourcePeerKey, false)
				} else {
					// Enter serveSSH after revocation and before stream cancellation.
					r.s.Revoke(r.g.ID)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					server, client := net.Pipe()
					c = client
					go func() {
						defer server.Close()
						r.s.serveSSH(ctx, server, protocol.Sandbox{}, r.g, &portForwardStream{id: "stream-one", peer: r.g.SourcePeerKey, cancel: cancel})
					}()
				}
				defer c.Close()
				var res response
				if err := readFrame(c, &res); err != nil || res.OK || !res.Denied || res.Error != "authorization denied" || r.calls.Load() != 0 {
					t.Fatalf("revocation before registration: %+v, %v, calls=%d", res, err, r.calls.Load())
				}
			})
		})
	}
}

func TestSSHConfirmDialValidation(t *testing.T) {
	for _, phase := range []string{"before", "after", "canceled"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSSHRig(t, func(_ context.Context, q protocol.SSHConfirmRequest, n int) (protocol.SSHConfirmReply, error) {
					if n > 1 {
						return protocol.SSHConfirmReply{}, context.DeadlineExceeded
					}
					return allowSSH(q)
				})
				var checks atomic.Int32
				var dialed atomic.Bool
				dial := r.s.cfg.DialSSH
				r.s.cfg.DialSSH = func(ctx context.Context, b protocol.Sandbox, g protocol.Grant, p protocol.SSHProjection) (net.Conn, error) {
					dialed.Store(true)
					return dial(ctx, b, g, p)
				}
				r.s.cfg.Authorize = func(ctx context.Context, g protocol.Grant) error {
					// The initial request and the first confirmation validate first.
					if checks.Add(1) <= 2 {
						return nil
					}
					if phase == "canceled" {
						<-ctx.Done()
						return ctx.Err()
					}
					if phase == "before" || dialed.Load() {
						return ErrSSHDenied
					}
					return nil
				}
				want := sshDenied
				if phase == "canceled" {
					want = sshUnreachable
				}
				c := r.pipe(r.g, "stream-one", r.g.SourcePeerKey, false)
				r.closed(c, r.g, want)
				if dialed.Load() != (phase == "after") {
					t.Fatalf("unexpected guest dial: %v", dialed.Load())
				}
			})
		})
	}
}
