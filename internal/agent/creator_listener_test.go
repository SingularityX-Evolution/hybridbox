//go:build !windows

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"golang.org/x/crypto/ssh"
)

type creatorRuntime struct {
	protocol.Runtime
	endpoint protocol.GuestEndpoint
}

func (r creatorRuntime) Endpoint(context.Context, string) (protocol.GuestEndpoint, error) {
	return r.endpoint, nil
}

// Model the VM endpoint and helper reply, but use the real SSH reverse
// channel, Unix listener, signed grant and encrypted peer connection.
func TestCreatorListenerReadiness(t *testing.T) {
	for _, runtime := range []string{"mac-vz", "linux-firecracker"} {
		t.Run(runtime, func(t *testing.T) {
			a, b, cancel := reviewEgressAgent(t)
			defer cancel()
			a.cfg.EgressPolicy = nil
			b.Runtime = runtime
			b.Resources.DiskGiB = 1
			b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator"}
			a.desired.Sandboxes = []protocol.Sandbox{b}
			sshServer := egressReviewServer(t, "success")
			a.runtimes[runtime] = creatorRuntime{a.runtimes["mac-vz"], sshServer.endpoint}
			grant := setupCreatorPeers(t, a, b)
			defer a.closeForwards(b.ID)
			a.cfg.CommandTimeout = 10 * time.Second
			cmd := a.desired.Commands[0]
			cmd.Sandbox = b
			a.desired.Commands[0] = cmd
			if err := a.command(t.Context(), cmd); err != nil {
				t.Fatal(err)
			}
			op := result(t, a, cmd.Operation.ID)
			if op.State != "succeeded" || !op.Runtime.Ready || op.Runtime.BootID != "boot-one" {
				t.Fatalf("create: state=%s ready=%v reason=%s", op.State, op.Runtime.Ready, op.Runtime.Reason)
			}
			s := a.egress[b.ID]
			ln, ok := s.listener.(*net.UnixListener)
			if !ok {
				t.Fatalf("listener type %T", s.listener)
			}
			st, err := os.Lstat(ln.Addr().String())
			if err != nil || st.Mode() != os.ModeSocket|0600 {
				t.Fatal("private guest socket missing")
			}
			sshServer.mu.Lock()
			forward := sshServer.forward
			sshServer.mu.Unlock()
			if forward == nil {
				t.Fatal("missing SSH forward")
			}
			addr := ssh.Marshal(struct {
				Host   string
				Port   uint32
				Origin string
				Source uint32
			}{"127.0.0.1", guestProxyPort, "127.0.0.1", 12345})
			ch, reqs, err := forward.OpenChannel("forwarded-tcpip", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			go ssh.DiscardRequests(reqs)
			const msg = "guest traffic"
			if _, err := io.WriteString(ch, msg); err != nil {
				t.Fatal(err)
			}
			read := func(n int, timeout time.Duration) (string, error) {
				t.Helper()
				done := make(chan error, 1)
				buf := make([]byte, n)
				go func() { _, err := io.ReadFull(ch, buf); done <- err }()
				select {
				case err := <-done:
					return string(buf), err
				case <-time.After(timeout):
					t.Fatal("guest read timed out")
					return "", nil
				}
			}
			if got, err := read(len(msg), 6*time.Second); err != nil || got != msg {
				t.Fatalf("creator round trip failed: %v", err)
			}
			active := func() int { a.mu.RLock(); defer a.mu.RUnlock(); return a.drain.counts[outbound] }
			if active() != 1 {
				t.Fatal("active creator stream missing from drain")
			}
			startCut := time.Now()
			if runtime == "mac-vz" {
				cancel()
			} else {
				a.mu.Lock()
				a.desired.RevokedGrants = []string{grant.ID}
				a.mu.Unlock()
			}
			if _, err := read(1, 900*time.Millisecond); !errors.Is(err, io.EOF) {
				t.Fatalf("expected guest EOF: %v", err)
			}
			for active() != 0 && time.Since(startCut) < 900*time.Millisecond {
				time.Sleep(time.Millisecond)
			}
			if active() != 0 || time.Since(startCut) >= 900*time.Millisecond {
				t.Fatal("stream did not drain within cutoff")
			}
			t.Logf("guest EOF and drain in %s", time.Since(startCut))
		})
	}
}

func setupCreatorPeers(t *testing.T, a *agent, b protocol.Sandbox) protocol.Grant {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a.public = pub
	relay, err := transport.NewLocalRelay(t.Context(), "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	start := func(id string) *transport.Server {
		t.Helper()
		cfg := transport.Config{NodeID: id, KeyPath: filepath.Join(t.TempDir(), "peer"), GrantPublicKey: pub, Region: relay.Region, DisableSTUN: true,
			Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
				return b, protocol.Service{}, nil
			},
			Authorize: func(context.Context, protocol.Grant) error { return nil },
			Egress: func(_ context.Context, _ protocol.Sandbox, _ protocol.Grant, c net.Conn) error {
				_, err := io.Copy(c, c)
				return err
			},
		}
		server, err := transport.NewServer(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		go server.Run(t.Context())
		return server
	}
	a.transport = start(b.NodeID)
	t.Cleanup(func() { a.transport.Close() })
	creator := start(b.NetworkPolicy.EgressNodeID)
	t.Cleanup(func() { creator.Close() })
	now := time.Now().UTC()
	grant := protocol.Grant{ID: protocol.NewID("grant"), Action: "egress", Actor: b.Owner, Project: b.Project,
		SourcePeerKey: a.transport.PeerKey(), SourceNodeID: b.NodeID, TargetNodeID: b.NetworkPolicy.EgressNodeID,
		TargetSandboxID: b.ID, TargetGeneration: b.Generation, TargetLeaseEpoch: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	signed, err := authz.Sign(priv, grant)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/egress/grants":
			_ = json.NewEncoder(w).Encode(protocol.Connection{Grant: signed, Address: creator.Address()})
		case "/v1/egress/grants/check":
			_ = json.NewEncoder(w).Encode(egress.CheckResult{Grant: grant})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(control.Close)
	ca := filepath.Join(t.TempDir(), "ca")
	if err := client.WritePrivateFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw})); err != nil {
		t.Fatal(err)
	}
	a.control, err = client.New(client.Config{URL: control.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.control.Close() })

	return grant
}

func TestCreatorSetupRejectsInsecureDirectory(t *testing.T) {
	a, b, cancel := reviewEgressAgent(t)
	defer cancel()
	b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator"}
	a.desired.Sandboxes = []protocol.Sandbox{b}
	dir := filepath.Join(a.cfg.RuntimeStateDir, "egress")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := a.ensureEgress(t.Context(), b, protocol.GuestEndpoint{}, "boot"); err == nil || err.Error() != "egress socket directory must be private" {
		t.Fatalf("startup failure lost: %v", err)
	}
	assertReviewEgressClean(t, a)
}
