package guest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testSSHServer struct {
	ep          protocol.GuestEndpoint
	handshakes  atomic.Int64
	mu          sync.Mutex
	serverConns []*ssh.ServerConn
	ln          net.Listener
	// rejectIPv4 rejects 127.0.0.1 direct-tcpip dials with ConnectionFailed.
	rejectIPv4 atomic.Bool
	// rejectPorts maps port -> ssh.RejectionReason for testing channel rejections.
	rejectPorts   map[int]ssh.RejectionReason
	onChannelOpen func(host string, port uint32)
}

func startTestSSHServer(t *testing.T) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSigner, err := ssh.NewSignerFromKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "sbx" || !bytes.Equal(k.Marshal(), userSigner.PublicKey().Marshal()) {
				return nil, os.ErrPermission
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testSSHServer{ln: ln}
	t.Cleanup(func() {
		_ = ln.Close()
		srv.closeAllServerConns()
	})
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				srv.handshakes.Add(1)
				srv.mu.Lock()
				srv.serverConns = append(srv.serverConns, conn)
				srv.mu.Unlock()
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for req := range chans {
					if req.ChannelType() != "direct-tcpip" {
						_ = req.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var target struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ssh.Unmarshal(req.ExtraData(), &target) != nil || (target.Host != "127.0.0.1" && target.Host != "::1") {
						_ = req.Reject(ssh.Prohibited, "only loopback")
						continue
					}
					if target.Host == "127.0.0.1" && srv.rejectIPv4.Load() {
						_ = req.Reject(ssh.ConnectionFailed, "ipv4 refused")
						continue
					}
					srv.mu.Lock()
					hook := srv.onChannelOpen
					reason, blocked := srv.rejectPorts[int(target.Port)]
					srv.mu.Unlock()
					if hook != nil {
						hook(target.Host, target.Port)
					}
					if blocked {
						_ = req.Reject(reason, "channel rejected by test policy")
						continue
					}
					up, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
					if err != nil {
						_ = req.Reject(ssh.ConnectionFailed, "connect failed")
						continue
					}
					ch, chReqs, err := req.Accept()
					if err != nil {
						_ = up.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						defer ch.Close()
						defer up.Close()
						done := make(chan struct{}, 2)
						go func() { _, _ = io.Copy(ch, up); done <- struct{}{} }()
						go func() { _, _ = io.Copy(up, ch); done <- struct{}{} }()
						<-done
					}()
				}
			}()
		}
	}()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	der, err := x509.MarshalPKCS8PrivateKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	knownPath := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownPath, []byte(knownhosts.Line([]string{ln.Addr().String()}, hostSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	srv.ep = protocol.GuestEndpoint{
		Address:        ln.Addr().String(),
		User:           "sbx",
		PrivateKeyPath: keyPath,
		KnownHostsPath: knownPath,
	}
	return srv
}

func (s *testSSHServer) closeAllServerConns() {
	s.mu.Lock()
	conns := append([]*ssh.ServerConn(nil), s.serverConns...)
	s.serverConns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func startEchoServer(t *testing.T, network, addr string) (int, error) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		return 0, err
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func TestSSHPoolMultiplexes20ConcurrentChannels(t *testing.T) {
	srv := startTestSSHServer(t)
	echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := NewSSHPool()
	defer pool.Close()

	const streams = 20
	var wg sync.WaitGroup
	opened := make([]net.Conn, streams)
	errCh := make(chan error, streams)
	ready := make(chan struct{})
	release := make(chan struct{})
	var readyCount atomic.Int32

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conn, err := pool.DialGuest(ctx, "sbx-1", "boot-1", srv.ep, echoPort)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			opened[idx] = conn
			defer conn.Close()
			msg := fmt.Sprintf("hello-stream-%02d", idx)
			if _, err := conn.Write([]byte(msg)); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
				errCh <- fmt.Errorf("stream %d echo %q err=%v", idx, buf, err)
				return
			}
			if readyCount.Add(1) == streams {
				close(ready)
			}
			<-release
		}(i)
	}
	select {
	case <-ready:
	case <-ctx.Done():
		close(release)
		t.Fatal("timed out waiting for 20 concurrent streams")
	}
	// Hold all 20 streams open simultaneously: with maxChannels=8, 20 streams
	// should require at most 3-4 SSH handshakes, strictly far below 20.
	hs := srv.handshakes.Load()
	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if hs < 3 || hs > 6 {
		t.Fatalf("expected multiplexed SSH handshakes in [3,6] for 20 concurrent streams, got %d", hs)
	}
}

func TestSSHPoolEvictsBrokenConnectionAndRebuilds(t *testing.T) {
	srv := startTestSSHServer(t)
	echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := NewSSHPool()
	defer pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c1, err := pool.DialGuest(ctx, "sbx-break", "boot-1", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	if srv.handshakes.Load() != 1 {
		t.Fatalf("expected 1 handshake, got %d", srv.handshakes.Load())
	}

	// Kill server-side SSH connection to simulate broken idle transport.
	srv.closeAllServerConns()
	time.Sleep(30 * time.Millisecond)

	// Next dial must detect the dead pooled SSH client, evict it, redial, and succeed.
	c2, err := pool.DialGuest(ctx, "sbx-break", "boot-1", srv.ep, echoPort)
	if err != nil {
		t.Fatalf("rebuild after broken SSH failed: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("echo after rebuild: %q %v", buf, err)
	}
	if srv.handshakes.Load() != 2 {
		t.Fatalf("expected 2 handshakes after broken rebuild, got %d", srv.handshakes.Load())
	}
}

func TestSSHPoolIPv6LoopbackFallback(t *testing.T) {
	echoPort, err := startEchoServer(t, "tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in test environment: %v", err)
	}
	srv := startTestSSHServer(t)
	srv.rejectIPv4.Store(true)

	pool := NewSSHPool()
	defer pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := pool.DialGuest(ctx, "sbx-v6", "boot-1", srv.ep, echoPort)
	if err != nil {
		t.Fatalf("IPv6 [::1] fallback failed: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("vite-v6")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "vite-v6" {
		t.Fatalf("unexpected v6 echo: %q %v", buf, err)
	}
	// Port refusal on IPv4 must NOT evict the healthy SSH connection.
	if srv.handshakes.Load() != 1 {
		t.Fatalf("expected 1 SSH handshake for IPv4->IPv6 fallback, got %d", srv.handshakes.Load())
	}
}

func TestSSHPoolIsolatesBootIDChangeAndIdleExpiry(t *testing.T) {
	srv := startTestSSHServer(t)
	echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := NewSSHPool()
	pool.idleTimeout = 80 * time.Millisecond
	defer pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c1, err := pool.DialGuest(ctx, "sbx-boot", "boot-A", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// Same boot reuses connection.
	c2, err := pool.DialGuest(ctx, "sbx-boot", "boot-A", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close()
	if srv.handshakes.Load() != 1 {
		t.Fatalf("same boot did not reuse SSH connection: %d", srv.handshakes.Load())
	}

	// BootID change must evict old SSH connection and establish a fresh one.
	c3, err := pool.DialGuest(ctx, "sbx-boot", "boot-B", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c3.Close()
	if srv.handshakes.Load() != 2 {
		t.Fatalf("boot change did not isolate SSH connection: %d", srv.handshakes.Load())
	}

	// Wait past idle timeout -> pool must close idle connection so next dial creates a new handshake.
	time.Sleep(160 * time.Millisecond)
	c4, err := pool.DialGuest(ctx, "sbx-boot", "boot-B", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c4.Close()
	if srv.handshakes.Load() != 3 {
		t.Fatalf("idle SSH connection was not cleaned up: %d", srv.handshakes.Load())
	}
}

func TestSSHPoolChannelRejectionPreservesHealthySiblingStreams(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "ipv4"
		if ipv6 {
			name = "ipv6"
		}
		t.Run(name, func(t *testing.T) {
			var echoPort int
			var err error
			if ipv6 {
				echoPort, err = startEchoServer(t, "tcp6", "[::1]:0")
				if err != nil {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
			} else {
				echoPort, err = startEchoServer(t, "tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
			}
			srv := startTestSSHServer(t)
			srv.rejectIPv4.Store(ipv6)
			srv.rejectPorts = map[int]ssh.RejectionReason{
				19001: ssh.Prohibited,
				19002: ssh.ResourceShortage,
			}
			pool := NewSSHPool()
			defer pool.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			// Open healthy stream A on the shared SSH connection.
			streamA, err := pool.DialGuest(ctx, "sbx-ch", "boot-1", srv.ep, echoPort)
			if err != nil {
				t.Fatal(err)
			}
			defer streamA.Close()

			// Stream B hits Prohibited and ResourceShortage on the SAME SSH client.
			for _, badPort := range []int{19001, 19002} {
				if c, err := pool.DialGuest(ctx, "sbx-ch", "boot-1", srv.ep, badPort); err == nil {
					c.Close()
					t.Fatalf("rejected port %d unexpectedly succeeded", badPort)
				}
			}

			// Stream A must remain alive with zero interruption and 1 SSH handshake total.
			for i := 0; i < 4; i++ {
				msg := fmt.Sprintf("alive-%d", i)
				if _, err := streamA.Write([]byte(msg)); err != nil {
					t.Fatalf("stream A broken after sibling channel rejection: %v", err)
				}
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(streamA, buf); err != nil || string(buf) != msg {
					t.Fatalf("stream A read failed: %q %v", buf, err)
				}
			}
			if srv.handshakes.Load() != 1 {
				t.Fatalf("channel rejection evicted healthy SSH client: handshakes=%d", srv.handshakes.Load())
			}
		})
	}
}

func TestSSHPoolOutOfOrderBootChangeAndDelayedRelease(t *testing.T) {
	srv := startTestSSHServer(t)
	echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := NewSSHPool()
	defer pool.Close()

	dialAEntered := make(chan struct{})
	dialARelease := make(chan struct{})
	var dialNum atomic.Int32
	origDial := pool.dialFunc
	pool.dialFunc = func(ctx context.Context, ep protocol.GuestEndpoint) (*ssh.Client, error) {
		n := dialNum.Add(1)
		if n == 1 {
			close(dialAEntered)
			select {
			case <-dialARelease:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return origDial(ctx, ep)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Start stale dial A (boot-A), pause mid-handshake.
	errA := make(chan error, 1)
	go func() {
		c, err := pool.DialGuest(ctx, "sbx-race", "boot-A", srv.ep, echoPort)
		if c != nil {
			_ = c.Close()
		}
		errA <- err
	}()
	<-dialAEntered

	// While A is mid-handshake, B arrives with boot-B and establishes a new pool.
	connB, err := pool.DialGuest(ctx, "sbx-race", "boot-B", srv.ep, echoPort)
	if err != nil {
		t.Fatalf("boot-B dial failed: %v", err)
	}
	defer connB.Close()

	// Release A (if not already cancelled by detach); A must fail without evicting B!
	close(dialARelease)
	if err := <-errA; err == nil {
		t.Fatal("stale boot-A dial unexpectedly succeeded after boot-B rotation")
	}

	// Verify B is still alive and its pool is intact.
	if _, err := connB.Write([]byte("still-b")); err != nil {
		t.Fatalf("boot-B connection killed by stale boot-A: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(connB, buf); err != nil || string(buf) != "still-b" {
		t.Fatalf("boot-B echo failed: %q %v", buf, err)
	}

	// Same-key eviction + rebuild + delayed Close of old stream must not decrement new pool's activeTotal.
	pool.dialFunc = origDial
	oldConn, err := pool.DialGuest(ctx, "sbx-rekey", "boot-1", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	pool.EvictSandbox("sbx-rekey")
	newConn, err := pool.DialGuest(ctx, "sbx-rekey", "boot-1", srv.ep, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer newConn.Close()
	// Delayed close of oldConn from evicted pool.
	_ = oldConn.Close()

	pool.mu.Lock()
	sp := pool.sandboxes["sbx-rekey"]
	activeTotal := 0
	if sp != nil {
		activeTotal = sp.activeTotal
	}
	pool.mu.Unlock()
	if activeTotal != 1 {
		t.Fatalf("delayed release corrupted rebuilt pool activeTotal=%d want 1", activeTotal)
	}
}

func TestSSHPoolColdStart48SuccessAnd49thLimit(t *testing.T) {
	srv := startTestSSHServer(t)
	echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := NewSSHPool()
	defer pool.Close()

	// Pause handshakes #2..#6 until handshake #1 finishes to prove wave re-arming
	// never prematurely rejects waiters when remaining dials are still in flight.
	firstDone := make(chan struct{})
	releaseOthers := make(chan struct{})
	var dialSeq atomic.Int32
	origDial := pool.dialFunc
	pool.dialFunc = func(ctx context.Context, ep protocol.GuestEndpoint) (*ssh.Client, error) {
		n := dialSeq.Add(1)
		if n > 1 && n <= 6 {
			select {
			case <-releaseOthers:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		cli, err := origDial(ctx, ep)
		if n == 1 {
			close(firstDone)
		}
		return cli, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const capTotal = DefaultMaxTotalStreamsPerSandbox // 48
	conns := make([]net.Conn, capTotal)
	errCh := make(chan error, capTotal)
	var wg sync.WaitGroup
	for i := 0; i < capTotal; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := pool.DialGuest(ctx, "sbx-48", "boot-1", srv.ep, echoPort)
			if err != nil {
				errCh <- fmt.Errorf("stream %d: %w", idx, err)
				return
			}
			conns[idx] = c
		}(i)
	}
	<-firstDone
	// Let wave 1 wake up and settle into wave 2 before releasing handshakes #2..#6.
	time.Sleep(40 * time.Millisecond)
	close(releaseOthers)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	// 49th concurrent stream must be rejected cleanly with concurrency limit.
	if c, err := pool.DialGuest(ctx, "sbx-48", "boot-1", srv.ep, echoPort); err == nil {
		_ = c.Close()
		t.Fatal("49th concurrent stream bypassed 48-stream limit")
	}
	if hs := srv.handshakes.Load(); hs != DefaultMaxSSHPerSandbox {
		t.Fatalf("expected %d SSH handshakes for 48 streams, got %d", DefaultMaxSSHPerSandbox, hs)
	}
}

func TestSSHPoolReusedChannelRetryNeverEvictsRotatedPool(t *testing.T) {
	t.Run("boot-rotation-during-reused-channel-open", func(t *testing.T) {
		srv := startTestSSHServer(t)
		echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pool := NewSSHPool()
		defer pool.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// Prime pool A (boot-A) with an idle SSH connection.
		c0, err := pool.DialGuest(ctx, "sbx-rot", "boot-A", srv.ep, echoPort)
		if err != nil {
			t.Fatal(err)
		}
		_ = c0.Close()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		srv.mu.Lock()
		srv.onChannelOpen = func(host string, port uint32) {
			if int(port) == echoPort {
				once.Do(func() {
					close(entered)
					<-release
				})
			}
		}
		srv.mu.Unlock()

		// Goroutine A reuses idle SSH client from pool A and blocks inside channel open.
		errA := make(chan error, 1)
		go func() {
			c, err := pool.DialGuest(ctx, "sbx-rot", "boot-A", srv.ep, echoPort)
			if c != nil {
				_ = c.Close()
			}
			errA <- err
		}()
		<-entered

		// Clear hook and rotate sandbox to boot-B, evicting pool A while A is mid-channel-open.
		srv.mu.Lock()
		srv.onChannelOpen = nil
		srv.mu.Unlock()

		connB, err := pool.DialGuest(ctx, "sbx-rot", "boot-B", srv.ep, echoPort)
		if err != nil {
			close(release)
			t.Fatalf("boot-B dial failed: %v", err)
		}
		defer connB.Close()

		close(release)
		if err := <-errA; err == nil {
			t.Fatal("stale boot-A reused channel retry unexpectedly succeeded after boot-B rotation")
		}

		// Pool B's connection, stream, and counters must remain 100% intact.
		if _, err := connB.Write([]byte("b-still-ok")); err != nil {
			t.Fatalf("boot-B stream killed by boot-A retry: %v", err)
		}
		buf := make([]byte, 10)
		if _, err := io.ReadFull(connB, buf); err != nil || string(buf) != "b-still-ok" {
			t.Fatalf("boot-B echo failed: %q %v", buf, err)
		}
		pool.mu.Lock()
		sp := pool.sandboxes["sbx-rot"]
		var bootID string
		var activeTotal int
		if sp != nil {
			bootID = sp.key.BootID
			activeTotal = sp.activeTotal
		}
		pool.mu.Unlock()
		if bootID != "boot-B" || activeTotal != 1 {
			t.Fatalf("rotated pool corrupted: bootID=%q activeTotal=%d want boot-B/1", bootID, activeTotal)
		}
	})

	t.Run("standalone-evict-during-reused-channel-open", func(t *testing.T) {
		srv := startTestSSHServer(t)
		echoPort, err := startEchoServer(t, "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pool := NewSSHPool()
		defer pool.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		c0, err := pool.DialGuest(ctx, "sbx-evict", "boot-A", srv.ep, echoPort)
		if err != nil {
			t.Fatal(err)
		}
		_ = c0.Close()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		srv.mu.Lock()
		srv.onChannelOpen = func(host string, port uint32) {
			if int(port) == echoPort {
				once.Do(func() {
					close(entered)
					<-release
				})
			}
		}
		srv.mu.Unlock()

		errA := make(chan error, 1)
		go func() {
			c, err := pool.DialGuest(ctx, "sbx-evict", "boot-A", srv.ep, echoPort)
			if c != nil {
				_ = c.Close()
			}
			errA <- err
		}()
		<-entered

		pool.EvictSandbox("sbx-evict")
		close(release)
		if err := <-errA; err == nil {
			t.Fatal("reused channel retry succeeded after standalone EvictSandbox")
		}
		pool.mu.Lock()
		recreated := pool.sandboxes["sbx-evict"] != nil
		pool.mu.Unlock()
		if recreated {
			t.Fatal("evicted sandbox pool was recreated by stale channel retry")
		}
	})
}
