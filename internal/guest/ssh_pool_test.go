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
	// allowHosts controls which loopback hosts direct-tcpip dials.
	// Defaults to both 127.0.0.1 and ::1.
	rejectIPv4 atomic.Bool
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
