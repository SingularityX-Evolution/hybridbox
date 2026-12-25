package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
)

func portForwardTestFixture(t *testing.T, ttl time.Duration) (*Server, protocol.Grant, ed25519.PrivateKey, func(context.Context, protocol.SignedGrant) (*PortForwardConn, error), func(context.Context, protocol.SignedGrant, string) error) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	g := protocol.Grant{
		ID:               protocol.NewID("grant"),
		Actor:            "alice",
		Project:          "research",
		SourcePeerKey:    key.NewNode().Public().String(),
		TargetNodeID:     "node-target",
		TargetSandboxID:  "sbx-target",
		TargetGeneration: 2,
		Action:           "port-forward",
		TargetPort:       3000,
		PolicyRevision:   1,
		IssuedAt:         now,
		ExpiresAt:        now.Add(ttl),
	}
	s := policyServer(testState())
	s.cfg.GrantPublicKey = pub
	s.portStreams = map[net.Conn]*portForwardStream{}
	s.cfg.Dial = func(ctx context.Context, sb protocol.Sandbox, svc protocol.Service) (net.Conn, error) {
		if svc.Port != g.TargetPort {
			return nil, fmt.Errorf("unexpected port %d", svc.Port)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	openStream := func(ctx context.Context, signed protocol.SignedGrant) (*PortForwardConn, error) {
		parsed, err := portForwardGrant(signed, time.Now())
		if err != nil {
			return nil, err
		}
		streamID := protocol.NewID("pf")
		serverSide, clientSide := net.Pipe()
		go s.handleWithPeer(ctx, serverSide, parsed.SourcePeerKey)
		if err := writeFrame(clientSide, protocol.ConnectHeader{Grant: signed, StreamID: streamID}); err != nil {
			clientSide.Close()
			return nil, err
		}
		var r response
		if err := readFrame(clientSide, &r); err != nil {
			clientSide.Close()
			return nil, err
		}
		if !r.OK {
			clientSide.Close()
			return nil, errors.New("port-forward denied: " + r.Error)
		}
		if err := clientSide.SetDeadline(parsed.ExpiresAt); err != nil {
			clientSide.Close()
			return nil, err
		}
		return &PortForwardConn{Conn: clientSide, streamID: streamID, renewable: r.StreamRenewal, done: make(chan struct{})}, nil
	}
	renewStreams := func(ctx context.Context, signed protocol.SignedGrant, streamID string) error {
		return sendOOBRenewal(ctx, s, signed, g.SourcePeerKey, streamID)
	}
	return s, g, priv, openStream, renewStreams
}

func sendOOBRenewal(ctx context.Context, s *Server, signed protocol.SignedGrant, peer, streamID string) error {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	go s.handleWithPeer(ctx, serverSide, peer)
	if err := writeFrame(clientSide, protocol.ConnectHeader{Grant: signed, Renew: &protocol.StreamRenewal{StreamID: streamID}}); err != nil {
		return err
	}
	var r response
	if err := readFrame(clientSide, &r); err != nil {
		return err
	}
	if !r.OK {
		return errors.New("renewal denied: " + r.Error)
	}
	return nil
}

func signPortForwardGrant(t *testing.T, priv ed25519.PrivateKey, g protocol.Grant) protocol.SignedGrant {
	t.Helper()
	signed, err := authz.Sign(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestPortForwardLongStreamRenewsLosslesslyAcrossTTL(t *testing.T) {
	const ttl = 250 * time.Millisecond
	_, g, priv, openStream, renewStreams := portForwardTestFixture(t, ttl)
	initial := signPortForwardGrant(t, priv, g)

	session, err := newPortForwardSession(initial, openStream, renewStreams, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var renewCount atomic.Int64
	var mu sync.Mutex
	cur := g
	go func() {
		_ = session.Maintain(ctx, func(context.Context) (protocol.SignedGrant, error) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Now().UTC()
			if !now.After(cur.IssuedAt) {
				now = cur.IssuedAt.Add(time.Millisecond)
			}
			cur.IssuedAt = now
			cur.ExpiresAt = now.Add(ttl)
			cur.PolicyRevision++
			renewCount.Add(1)
			return authz.Sign(priv, cur)
		})
	}()

	// Open 6 concurrent raw TCP streams sharing the single grant and run for ~950ms (> 3x TTL).
	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	for id := 0; id < 6; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := session.Dial(ctx)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", id, err)
				return
			}
			defer conn.Close()
			deadline := time.Now().Add(950 * time.Millisecond)
			seq := 0
			for time.Now().Before(deadline) {
				// Include arbitrary binary bytes (0x00, 0xFF, JSON-like braces) to prove zero framing pollution.
				payload := []byte{0x00, byte(id), byte(seq), 0xff, '{', '"', 'x', '"', ':', '1', '}', '\r', '\n'}
				if _, err := conn.Write(payload); err != nil {
					errCh <- fmt.Errorf("stream %d write seq %d: %w", id, seq, err)
					return
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(conn, got); err != nil {
					errCh <- fmt.Errorf("stream %d read seq %d: %w", id, seq, err)
					return
				}
				if !bytes.Equal(got, payload) {
					errCh <- fmt.Errorf("stream %d seq %d corrupted: got %x want %x", id, seq, got, payload)
					return
				}
				seq++
				time.Sleep(60 * time.Millisecond)
			}
		}(id)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if renewCount.Load() < 3 {
		t.Fatalf("expected >= 3 renewals across 950ms with 250ms TTL, got %d", renewCount.Load())
	}
}

func TestPortForwardUnrenewedStreamDisconnectsAtExpiry(t *testing.T) {
	const ttl = 180 * time.Millisecond
	_, g, priv, openStream, _ := portForwardTestFixture(t, ttl)
	initial := signPortForwardGrant(t, priv, g)
	conn, err := openStream(context.Background(), initial)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !conn.Renewable() {
		t.Fatal("expected StreamRenewal capability")
	}
	// Extend local read deadline so we observe the server closing at ExpiresAt.
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("unrenewed stream stayed open past expiry")
	}
	if elapsed < 100*time.Millisecond || elapsed > 800*time.Millisecond {
		t.Fatalf("unexpected disconnect timing %v for %v TTL (err=%v)", elapsed, ttl, err)
	}
}

func TestPortForwardRevocationDisconnectsActiveStreamPromptly(t *testing.T) {
	t.Run("explicit-revoke", func(t *testing.T) {
		s, g, priv, openStream, _ := portForwardTestFixture(t, 10*time.Second)
		conn, err := openStream(context.Background(), signPortForwardGrant(t, priv, g))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		start := time.Now()
		go func() {
			time.Sleep(40 * time.Millisecond)
			s.Revoke(g.ID)
		}()
		_, err = conn.Read(make([]byte, 1))
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("explicit revoke did not close stream promptly: elapsed=%v err=%v", time.Since(start), err)
		}
	})
	t.Run("policy-ticker-revoke", func(t *testing.T) {
		s, g, priv, openStream, _ := portForwardTestFixture(t, 10*time.Second)
		var revoked atomic.Bool
		s.cfg.Authorize = func(context.Context, protocol.Grant) error {
			if revoked.Load() {
				return errors.New("grant revoked")
			}
			return nil
		}
		conn, err := openStream(context.Background(), signPortForwardGrant(t, priv, g))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		start := time.Now()
		revoked.Store(true)
		_, err = conn.Read(make([]byte, 1))
		if err == nil || time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("policy revocation did not cut stream within 1.5s: elapsed=%v err=%v", time.Since(start), err)
		}
	})
}

func TestPortForwardRenewalRejectsUnauthorizedAndInvalidGrants(t *testing.T) {
	for _, mode := range []string{
		"wrong-peer",
		"wrong-actor",
		"wrong-sandbox",
		"wrong-port",
		"wrong-generation",
		"wrong-signature",
		"replay",
		"same-expiry",
		"policy-regression",
		"revoked",
		"unknown-stream-id",
	} {
		t.Run(mode, func(t *testing.T) {
			s, g, priv, openStream, _ := portForwardTestFixture(t, 2*time.Second)
			initial := signPortForwardGrant(t, priv, g)
			conn, err := openStream(context.Background(), initial)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			time.Sleep(5 * time.Millisecond)
			next := g
			next.IssuedAt = time.Now().UTC()
			next.ExpiresAt = next.IssuedAt.Add(3 * time.Second)
			next.PolicyRevision = g.PolicyRevision + 1
			peer := g.SourcePeerKey
			streamID := conn.StreamID()

			switch mode {
			case "wrong-peer":
				peer = key.NewNode().Public().String()
			case "wrong-actor":
				next.Actor = "mallory"
			case "wrong-sandbox":
				next.TargetSandboxID = "sbx-other"
			case "wrong-port":
				next.TargetPort = 8080
			case "wrong-generation":
				next.TargetGeneration++
			case "replay":
				next = g
			case "same-expiry":
				next.ExpiresAt = g.ExpiresAt
			case "policy-regression":
				next.PolicyRevision = 0
			case "revoked":
				s.Revoke(g.ID)
			case "unknown-stream-id":
				streamID = "pf-does-not-exist"
			}

			signed := signPortForwardGrant(t, priv, next)
			if mode == "wrong-signature" {
				signed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			}
			if err := sendOOBRenewal(context.Background(), s, signed, peer, streamID); err == nil {
				t.Fatalf("mode %s: unauthorized renewal was accepted", mode)
			}
		})
	}
}

func TestPortForward100ConcurrentConnectionsUseSingleGrant(t *testing.T) {
	_, g, priv, openStream, renewStreams := portForwardTestFixture(t, 30*time.Second)
	var grantRequests atomic.Int64
	issueGrant := func() protocol.SignedGrant {
		grantRequests.Add(1)
		return signPortForwardGrant(t, priv, g)
	}
	initial := issueGrant()
	session, err := newPortForwardSession(initial, openStream, renewStreams, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = Forward(ctx, ln, session.Dial)
	}()

	const total = 100
	var wg sync.WaitGroup
	errCh := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("conn %d dial: %w", idx, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := fmt.Sprintf("req-%03d", idx)
			if _, err := c.Write([]byte(msg)); err != nil {
				errCh <- fmt.Errorf("conn %d write: %w", idx, err)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
				errCh <- fmt.Errorf("conn %d read %q err=%v", idx, got, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if grantRequests.Load() != 1 {
		t.Fatalf("expected exactly 1 grant for 100 concurrent connections, got %d", grantRequests.Load())
	}
}
