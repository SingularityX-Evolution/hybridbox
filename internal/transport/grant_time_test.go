package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func skewFixture(t *testing.T, action string) (*Server, protocol.Grant, ed25519.PrivateKey) {
	t.Helper()
	s, g, priv, _, _ := portForwardTestFixture(t, time.Minute)
	if action == protocol.ActionSSHTunnel {
		sb := testState()
		sb.BootID = "boot-skew"
		s.cfg.Lookup = policyServer(sb).cfg.Lookup
		g.Action, g.TargetPort, g.TargetBootID = action, 0, sb.BootID
		g.SSHProfile, g.SSHKeyRevision = protocol.SSHShell, 1
		g.SSHHostKeySHA256 = "SHA256:" + strings.Repeat("A", 43)
		s.cfg.ConfirmSSH = func(_ context.Context, r protocol.SSHConfirmRequest) (protocol.SSHConfirmReply, error) {
			p := protocol.SSHProjection{SandboxID: sb.ID, BootID: sb.BootID, Revision: 1, Slot: "slot-test", Digest: protocol.SSHDigest(nil)}
			return protocol.SSHConfirmReply{Nonce: r.Nonce, Allowed: map[string]protocol.SSHPermit{r.Sessions[0].SessionID: {Projection: p}}}, nil
		}
		s.cfg.DialSSH = func(ctx context.Context, sb protocol.Sandbox, _ protocol.Grant, _ protocol.SSHProjection) (net.Conn, error) {
			return s.cfg.Dial(ctx, sb, protocol.Service{Port: 3000})
		}
	}
	return s, g, priv
}

// Freeze receiver time even while frames cross net.Pipe. A real timer would
// make the 5s + 1ms rejection case dependent on scheduler latency under -race.
func TestStreamGrantClockSkew(t *testing.T) {
	for _, action := range []string{"port-forward", protocol.ActionSSHTunnel} {
		for _, delta := range []time.Duration{85 * time.Millisecond, 154 * time.Millisecond, 5 * time.Second, 5001 * time.Millisecond, 30 * time.Second} {
			t.Run(action+"/"+delta.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					checkStreamClock(t, action, delta)
				})
			})
		}
	}
}

func checkStreamClock(t *testing.T, action string, delta time.Duration) {
	s, g, priv := skewFixture(t, action)
	ctx, cancel := context.WithCancel(t.Context())
	defer func() {
		cancel()
		// Let the SSH confirmation loop observe the empty stream set
		// on its next tick before the fake clock stops.
		synctest.Wait()
		time.Sleep(250 * time.Millisecond)
	}()
	parse := portForwardGrant
	if action == protocol.ActionSSHTunnel {
		parse = SSHGrant
	}
	sign := func(offset time.Duration) protocol.SignedGrant {
		t.Helper()
		next := g
		next.IssuedAt = time.Now().UTC().Add(offset)
		next.ExpiresAt = next.IssuedAt.Add(time.Minute)
		signed := signPortForwardGrant(t, priv, next)
		got, err := parse(signed, time.Now())
		if offset > 5*time.Second {
			if !errors.Is(err, authz.ErrGrantClockSkew) {
				t.Fatalf("expected skew denial, got %v", err)
			}
		} else if err != nil || got != next {
			t.Fatalf("client rejected or modified grant: %v", err)
		}
		return signed
	}
	open := func(signed protocol.SignedGrant, allow bool) {
		t.Helper()
		server, client := net.Pipe()
		t.Cleanup(func() { client.Close() })
		go s.handleWithPeer(ctx, server, g.SourcePeerKey)
		if err := writeFrame(client, protocol.ConnectHeader{Grant: signed, StreamID: "skew-stream"}); err != nil {
			t.Fatal(err)
		}
		var r response
		if err := readFrame(client, &r); err != nil || r.OK != allow || r.Denied == allow || r.StreamRenewal != allow {
			t.Fatalf("open: %+v, %v", r, err)
		}
	}
	allow := delta <= 5*time.Second
	open(sign(delta), allow)
	if !allow {
		// Give the rejected renewal a live target with the same scope.
		open(sign(0), true)
	}
	time.Sleep(time.Second)
	err := sendOOBRenewal(ctx, s, sign(delta), g.SourcePeerKey, "skew-stream")
	if allow && err != nil || !allow && !errors.Is(err, ErrPortForwardAuthorizationDenied) {
		t.Fatalf("renewal: %v", err)
	}
	want := g.ExpiresAt
	if allow {
		want = want.Add(time.Second + delta)
		// Both alternatives are inside the clock window, but
		// neither advances both timestamps on the issuer's clock.
		time.Sleep(time.Second)
		for _, advanceIssue := range []bool{false, true} {
			stale := g
			stale.IssuedAt, stale.ExpiresAt = want.Add(-time.Minute), want
			if advanceIssue {
				stale.IssuedAt = stale.IssuedAt.Add(time.Millisecond)
			} else {
				stale.ExpiresAt = want.Add(time.Millisecond)
			}
			err := sendOOBRenewal(ctx, s, signPortForwardGrant(t, priv, stale), g.SourcePeerKey, "skew-stream")
			if !errors.Is(err, ErrPortForwardAuthorizationDenied) {
				t.Fatalf("non-advancing renewal: %v", err)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) != 1 {
		t.Fatalf("active streams: %d", len(s.active))
	}
	for _, live := range s.active {
		if !live.ExpiresAt.Equal(want) {
			t.Errorf("renewal deadline %v, want %v", live.ExpiresAt, want)
		}
	}
}

func TestGrantClockSkewInvalidIntervals(t *testing.T) {
	for _, action := range []string{"port-forward", protocol.ActionSSHTunnel, "exec"} {
		s, g, priv := skewFixture(t, action)
		parse := portForwardGrant
		switch action {
		case "exec":
			g.Action, g.TargetPort = action, 0
			parse = terminalGrant
		case protocol.ActionSSHTunnel:
			parse = SSHGrant
		}
		now := g.IssuedAt
		for _, tc := range []struct {
			name       string
			start, end time.Duration
		}{
			{"expired", -time.Minute, -time.Nanosecond},
			{"expires-now", -time.Minute, 0},
			{"zero-ttl", time.Second, time.Second},
			{"negative-ttl", 2 * time.Second, time.Second},
			{"oversize", time.Second, time.Second + 5*time.Minute + time.Nanosecond},
		} {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				bad := g
				bad.IssuedAt, bad.ExpiresAt = now.Add(tc.start), now.Add(tc.end)
				// Exercise both receivers independently of Sign's validity checks.
				raw, err := json.Marshal(bad)
				if err != nil {
					t.Fatal(err)
				}
				enc := base64.RawURLEncoding
				signed := protocol.SignedGrant{Payload: enc.EncodeToString(raw), Signature: enc.EncodeToString(ed25519.Sign(priv, raw))}
				if _, err := parse(signed, now); err == nil {
					t.Fatal("client accepted invalid interval")
				}
				if _, err := authz.Verify(s.cfg.GrantPublicKey, signed, now); err == nil {
					t.Fatal("node accepted invalid interval")
				}
			})
		}
	}
}

func TestMaintainGrantClockSkew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, g, priv, open, renew := portForwardTestFixture(t, 5*time.Minute)
		start := time.Now()
		g.IssuedAt, g.ExpiresAt = g.IssuedAt.Add(5*time.Second), g.ExpiresAt.Add(5*time.Second)
		s, err := newPortForwardSession(signPortForwardGrant(t, priv, g), open, renew, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = s.Maintain(t.Context(), func(context.Context) (protocol.SignedGrant, error) {
			calls++
			if elapsed := time.Since(start); elapsed != 275*time.Second || g.ExpiresAt.Sub(time.Now()) != 30*time.Second {
				t.Errorf("renewal fired at %v", elapsed)
			}
			return protocol.SignedGrant{}, ErrPortForwardAuthorizationDenied
		})
		if calls != 1 || !errors.Is(err, ErrPortForwardAuthorizationDenied) {
			t.Fatalf("renewed %d times, got %v", calls, err)
		}
	})
}
