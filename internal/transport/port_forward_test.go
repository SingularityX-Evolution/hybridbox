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
		if r.Denied {
			return fmt.Errorf("%w: %s", ErrPortForwardAuthorizationDenied, r.Error)
		}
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
		"regressed-issue",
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
			case "regressed-issue":
				next.IssuedAt = g.IssuedAt.Add(-time.Millisecond)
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

func TestPortForwardConcurrentDialWithBatchRenewal(t *testing.T) {
	const ttl = 260 * time.Millisecond
	s, g0, priv, openStream, renewStreams := portForwardTestFixture(t, ttl)

	// Gate stream B's server-side Dial so B is already registered in s.portStreams
	// when batch renewal G1 runs and ACKs, before B's handshake completes.
	var dialCount atomic.Int32
	bEnteredDial := make(chan struct{})
	bReleaseDial := make(chan struct{})
	origDial := s.cfg.Dial
	s.cfg.Dial = func(ctx context.Context, sb protocol.Sandbox, svc protocol.Service) (net.Conn, error) {
		if dialCount.Add(1) == 2 {
			close(bEnteredDial)
			select {
			case <-bReleaseDial:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return origDial(ctx, sb, svc)
	}

	initial := signPortForwardGrant(t, priv, g0)
	session, err := newPortForwardSession(initial, openStream, renewStreams, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Stream A opens normally under G0.
	streamA, err := session.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer streamA.Close()

	// Stream B starts dialing under G0 and pauses inside server Dial.
	type dialRes struct {
		c   net.Conn
		err error
	}
	resB := make(chan dialRes, 1)
	go func() {
		c, err := session.Dial(ctx)
		resB <- dialRes{c, err}
	}()
	<-bEnteredDial

	// Issue G1 and apply batch renewal while B is registered on server but not yet returned to client.
	time.Sleep(10 * time.Millisecond)
	g1 := g0
	g1.IssuedAt = time.Now().UTC()
	g1.ExpiresAt = g1.IssuedAt.Add(1200 * time.Millisecond)
	g1.PolicyRevision++
	signedG1 := signPortForwardGrant(t, priv, g1)

	session.mu.Lock()
	session.signed = signedG1
	session.grant = g1
	session.mu.Unlock()
	if err := session.propagateRenewal(ctx, signedG1, g1, g0.ExpiresAt); err != nil {
		t.Fatalf("batch renewal failed: %v", err)
	}

	// Now release B: client Dial must idempotently confirm G1 on B and extend B's local deadline.
	close(bReleaseDial)
	rb := <-resB
	if rb.err != nil {
		t.Fatalf("stream B failed after concurrent batch renewal: %v", rb.err)
	}
	streamB := rb.c
	defer streamB.Close()

	// Wait past G0.ExpiresAt and verify BOTH A and B still transfer bidirectionally!
	time.Sleep(time.Until(g0.ExpiresAt) + 120*time.Millisecond)
	for name, c := range map[string]net.Conn{"A": streamA, "B": streamB} {
		msg := []byte("post-g0-" + name)
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("stream %s write failed past G0 expiry: %v", name, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("stream %s read failed past G0 expiry: %q %v", name, got, err)
		}
	}
}

func TestPortForwardOOBRetryDoesNotRepeatControlRenewAndSkipsExpiredSibling(t *testing.T) {
	const ttl = 900 * time.Millisecond
	s, g0, priv, openStream, realRenew := portForwardTestFixture(t, ttl)

	// Inject an already-expired sibling stream on the server to verify batch renewal skips it
	// rather than vetoing healthy sibling streams.
	expiredConn, expiredPeer := net.Pipe()
	defer expiredConn.Close()
	defer expiredPeer.Close()
	expiredGrant := g0
	expiredGrant.ExpiresAt = time.Now().Add(-time.Second)
	s.mu.Lock()
	s.active[expiredConn] = expiredGrant
	s.portStreams[expiredConn] = &portForwardStream{
		id:      "pf-expired-sibling",
		peer:    g0.SourcePeerKey,
		conn:    expiredConn,
		changed: make(chan struct{}, 1),
	}
	s.mu.Unlock()

	var oobAttempts atomic.Int64
	flakyRenew := func(ctx context.Context, signed protocol.SignedGrant, streamID string) error {
		n := oobAttempts.Add(1)
		if n == 1 {
			return errors.New("transient OOB transport blip")
		}
		if n == 2 {
			// Simulate lost ACK: server actually applies G1, client sees error!
			if err := realRenew(ctx, signed, streamID); err != nil {
				return err
			}
			return errors.New("lost OOB ACK")
		}
		// 3rd attempt must succeed idempotently on server!
		return realRenew(ctx, signed, streamID)
	}

	initial := signPortForwardGrant(t, priv, g0)
	session, err := newPortForwardSession(initial, openStream, flakyRenew, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	stream, err := session.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	var httpRenewCalls atomic.Int64
	renewDone := make(chan struct{})
	var mu sync.Mutex
	cur := g0
	go func() {
		_ = session.Maintain(ctx, func(context.Context) (protocol.SignedGrant, error) {
			mu.Lock()
			defer mu.Unlock()
			calls := httpRenewCalls.Add(1)
			now := time.Now().UTC()
			if !now.After(cur.IssuedAt) {
				now = cur.IssuedAt.Add(time.Millisecond)
			}
			cur.IssuedAt = now
			cur.ExpiresAt = now.Add(2 * time.Second)
			cur.PolicyRevision++
			if calls == 1 {
				defer func() {
					go func() {
						// Signal once OOB finishes retrying.
						for oobAttempts.Load() < 3 {
							time.Sleep(10 * time.Millisecond)
						}
						close(renewDone)
					}()
				}()
			}
			return authz.Sign(priv, cur)
		})
	}()

	select {
	case <-renewDone:
	case <-ctx.Done():
		t.Fatal("timed out waiting for flaky OOB renewal to converge")
	}
	// Wait past original G0 expiry and verify stream is still healthy and HTTP renew was only called ONCE.
	time.Sleep(time.Until(g0.ExpiresAt) + 80*time.Millisecond)
	if got := httpRenewCalls.Load(); got != 1 {
		t.Fatalf("HTTP control renew called %d times during OOB retry, want strictly 1", got)
	}
	if _, err := stream.Write([]byte("healthy")); err != nil {
		t.Fatalf("healthy stream failed after OOB retry: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "healthy" {
		t.Fatalf("healthy stream echo failed: %q %v", buf, err)
	}
}

type failingReadConn struct {
	net.Conn
	err error
}

func (f *failingReadConn) Read([]byte) (int, error) { return 0, f.err }

func TestBridgeHardErrorCancelsSilentPeerAndCleanHalfCloseWorks(t *testing.T) {
	t.Run("hard-error-cancels-silent-reverse", func(t *testing.T) {
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		defer a2.Close()
		defer b2.Close()
		// b2 never writes or closes (silent peer), while a1 hits a hard read error.
		done := make(chan struct{})
		go func() {
			bridge(context.Background(), &failingReadConn{Conn: a1, err: errors.New("connection reset by peer")}, b1)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("bridge hung waiting on silent peer after hard error")
		}
	})

	t.Run("clean-eof-preserves-half-close", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		upstreamDone := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				upstreamDone <- err
				return
			}
			defer c.Close()
			got, err := io.ReadAll(c)
			if err != nil || string(got) != "ping" {
				upstreamDone <- fmt.Errorf("upstream got %q err=%v", got, err)
				return
			}
			_, err = c.Write([]byte("pong"))
			upstreamDone <- err
		}()
		lnClient, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer lnClient.Close()
		go func() {
			a, err := lnClient.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				a.Close()
				return
			}
			bridge(context.Background(), a, b)
		}()
		cli, err := net.Dial("tcp", lnClient.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		if _, err := cli.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if err := cli.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(cli)
		if err != nil || string(resp) != "pong" {
			t.Fatalf("half-close response %q err=%v", resp, err)
		}
		if err := <-upstreamDone; err != nil {
			t.Fatal(err)
		}
	})
}

func TestPortForwardSessionCloseWakesMaintain(t *testing.T) {
	_, g, priv, openStream, renewStreams := portForwardTestFixture(t, time.Minute)
	session, err := newPortForwardSession(signPortForwardGrant(t, priv, g), openStream, renewStreams, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var renewCalls atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- session.Maintain(context.Background(), func(context.Context) (protocol.SignedGrant, error) {
			renewCalls.Add(1)
			return protocol.SignedGrant{}, errors.New("should not be called")
		})
	}()
	time.Sleep(20 * time.Millisecond)
	_ = session.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Session.Close did not wake Maintain promptly")
	}
	if renewCalls.Load() != 0 {
		t.Fatalf("Maintain invoked renew after Session.Close: %d", renewCalls.Load())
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
