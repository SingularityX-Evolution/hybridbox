package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Only SSH protocol control messages are real here. No guest command is run and
// no host VM is created. The fixture models hostile/stalled setup responses.
type egressReviewSSH struct {
	listener    net.Listener
	endpoint    protocol.GuestEndpoint
	mode        string
	seen        chan string
	mu          sync.Mutex
	connections map[net.Conn]bool
	forward     *ssh.ServerConn
	closed      bool
	wg          sync.WaitGroup
}

func egressReviewServer(t *testing.T, mode string) *egressReviewSSH {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	private := filepath.Join(dir, "key")
	hosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hosts, []byte(knownhosts.Line([]string{listener.Addr().String()}, signer.PublicKey())+"\n"), 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	s := &egressReviewSSH{listener: listener, mode: mode, seen: make(chan string, 16), connections: map[net.Conn]bool{}, endpoint: protocol.GuestEndpoint{Address: listener.Addr().String(), User: "sbx", PrivateKeyPath: private, KnownHostsPath: hosts}}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				raw.Close()
				return
			}
			s.connections[raw] = true
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer raw.Close()
				defer func() { s.mu.Lock(); delete(s.connections, raw); s.mu.Unlock() }()
				if s.mode == "hang-handshake" {
					s.note("handshake")
					_, _ = io.Copy(io.Discard, raw)
					return
				}
				conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go func() {
					for req := range requests {
						switch req.Type {
						case "tcpip-forward":
							s.mu.Lock()
							s.forward = conn
							s.mu.Unlock()
							s.note("forward")
							if s.mode != "hang-forward" {
								_ = req.Reply(s.mode != "reject-forward", nil)
							}
						case "cancel-tcpip-forward":
							_ = req.Reply(true, nil)
						default:
							_ = req.Reply(false, nil)
						}
					}
				}()
				for ch := range channels {
					s.note("session")
					if s.mode == "hang-session" {
						continue
					}
					if s.mode != "success" {
						_ = ch.Reject(ssh.Prohibited, "fixture rejected setup")
						continue
					}
					channel, requests, err := ch.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer channel.Close()
						for request := range requests {
							if request.Type != "exec" {
								_ = request.Reply(false, nil)
								continue
							}
							_ = request.Reply(true, nil)
							_, _ = io.ReadAll(channel)
							_ = json.NewEncoder(channel).Encode(guest.Reply{Result: &protocol.ExecResult{State: "completed", ExitCode: 0}})
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}()
		}
	}()
	t.Cleanup(s.Close)
	return s
}
func (s *egressReviewSSH) note(value string) {
	select {
	case s.seen <- value:
	default:
	}
}
func (s *egressReviewSSH) Close() {
	s.mu.Lock()
	s.closed = true
	s.listener.Close()
	for conn := range s.connections {
		conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}
func (s *egressReviewSSH) await(t *testing.T, want string) {
	t.Helper()
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case event := <-s.seen:
			if event == want {
				return
			}
		case <-timeout.C:
			t.Fatal("SSH setup never reached " + want)
		}
	}
}
func reviewEgressAgent(t *testing.T) (*agent, protocol.Sandbox, context.CancelFunc) {
	t.Helper()
	a, _, _, command := fixture(t)
	dir, err := os.MkdirTemp("/tmp", "sbx-egress-review-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a.cfg.RuntimeStateDir = dir
	a.cfg.EgressPolicy = &EgressPolicy{}
	lifetime, cancel := context.WithCancel(context.Background())
	a.runContext = lifetime
	t.Cleanup(cancel)
	return a, command.Sandbox, cancel
}
func assertReviewEgressClean(t *testing.T, a *agent) {
	t.Helper()
	if len(a.egress) != 0 {
		t.Fatal("failed setup retained session")
	}
	entries, err := os.ReadDir(filepath.Join(a.cfg.RuntimeStateDir, "egress"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed setup leaked %d socket files", len(entries))
	}
}

func TestEgressReviewStalledSSHSetupRespectsOperationCancellation(t *testing.T) {
	for _, mode := range []string{"hang-handshake", "hang-forward", "hang-session"} {
		t.Run(mode, func(t *testing.T) {
			a, b, cancelLife := reviewEgressAgent(t)
			defer cancelLife()
			server := egressReviewServer(t, mode)
			setup, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.ensureEgress(setup, b, server.endpoint, "boot-review") }()
			if mode == "hang-handshake" {
				server.await(t, "handshake")
			} else if mode == "hang-forward" {
				server.await(t, "forward")
			} else {
				server.await(t, "session")
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("cancelled setup succeeded")
				}
			case <-time.After(2 * time.Second):
				server.Close()
				<-done
				t.Fatal("SSH setup ignored operation cancellation")
			}
			assertReviewEgressClean(t, a)
		})
	}
}
func TestEgressReviewFailedStagesClosePrivateSocket(t *testing.T) {
	t.Run("proxy-policy", func(t *testing.T) {
		a, b, cancel := reviewEgressAgent(t)
		defer cancel()
		a.cfg.EgressPolicy.DenyHosts = []string{"invalid/host"}
		if err := a.ensureEgress(context.Background(), b, protocol.GuestEndpoint{}, "boot-review"); err == nil {
			t.Fatal("invalid proxy policy succeeded")
		}
		assertReviewEgressClean(t, a)
	})
	for _, mode := range []string{"reject-forward", "fail-config"} {
		t.Run(mode, func(t *testing.T) {
			a, b, cancel := reviewEgressAgent(t)
			defer cancel()
			server := egressReviewServer(t, mode)
			ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := a.ensureEgress(ctx, b, server.endpoint, "boot-review"); err == nil {
				t.Fatal("failed fixture succeeded")
			}
			assertReviewEgressClean(t, a)
		})
	}
}
func TestEgressReviewReadySessionSurvivesSetupContextAndClosesOnRevocation(t *testing.T) {
	a, b, cancelLife := reviewEgressAgent(t)
	defer cancelLife()
	server := egressReviewServer(t, "success")
	setup, cancel := context.WithCancel(context.Background())
	if err := a.ensureEgress(setup, b, server.endpoint, "boot-review"); err != nil {
		cancel()
		t.Fatal(err)
	}
	session := a.egress[b.ID]
	cancel()
	select {
	case <-session.done:
		t.Fatal("successful session inherited operation cancellation")
	case <-time.After(1100 * time.Millisecond):
	}
	a.mu.Lock()
	sandboxes := append([]protocol.Sandbox(nil), a.desired.Sandboxes...)
	sandboxes[0].AccessRevoked = true
	a.desired.Sandboxes = sandboxes
	a.mu.Unlock()
	select {
	case <-session.done:
	case <-time.After(900 * time.Millisecond):
		t.Fatal("revocation did not close established egress")
	}
	a.closeForwards(b.ID)
	assertReviewEgressClean(t, a)
}
func TestEgressReviewWatchdogExpiryAndLeaseChange(t *testing.T) {
	for _, reason := range []string{"setup timeout", "policy stale", "lease expiry"} {
		t.Run(reason, func(t *testing.T) {
			a, _, _, command := fixture(t)
			lifetime, cancel := context.WithCancel(context.Background())
			defer cancel()
			setup, stop := context.WithCancel(context.Background())
			defer stop()
			installed := make(chan struct{})
			if reason != "setup timeout" {
				close(installed)
			}
			go a.watchEgressAuthorization(lifetime, setup, installed, command.Sandbox.ID, command.Sandbox.Generation, cancel, command.Sandbox.NetworkPolicy)
			a.mu.Lock()
			switch reason {
			case "setup timeout":
				stop()
			case "policy stale":
				a.refreshed = time.Now().Add(-policyTTL - time.Second)
			case "lease expiry":
				limits := protocol.DefaultNodeLimits()
				a.cfg.Limits = &limits
				a.lease = protocol.NodeLease{Epoch: 1, ExpiresAt: time.Now().Add(-time.Second)}
				a.desired.LeaseEpoch = 1
			}
			a.mu.Unlock()
			select {
			case <-lifetime.Done():
			case <-time.After(900 * time.Millisecond):
				t.Fatal("watchdog did not fence " + reason)
			}
		})
	}
}
