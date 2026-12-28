//go:build integration

package websso

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"github.com/tailscale/tailcat"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

func terminalTestRelay(t *testing.T) (context.Context, *transport.LocalRelay) {
	t.Helper()
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	return ctx, relay
}

func terminalTestControl(t *testing.T, address string, private ed25519.PrivateKey) (*Server, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	var renewals atomic.Int32
	var denied atomic.Bool
	var mu sync.Mutex
	var original protocol.Grant
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer gateway-user" {
			t.Error("terminal control lost authenticated identity")
			w.WriteHeader(403)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/connections" {
			var request protocol.ConnectionRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.SandboxID != "sbx-test" || request.Action != "exec" {
				w.WriteHeader(400)
				return
			}
			original = protocol.Grant{ID: "grant-session", Actor: "alice", Project: "project", SourcePeerKey: request.SourcePeerKey,
				TargetNodeID: "node-test", TargetSandboxID: "sbx-test", TargetGeneration: 1, Action: "exec", PolicyRevision: 1}
		} else if r.URL.Path == "/v1/connections/grant-session/renew" {
			var request map[string]string
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request) != 1 || request["source_peer_key"] != original.SourcePeerKey {
				w.WriteHeader(403)
				return
			}
			renewals.Add(1)
			if denied.Load() {
				w.WriteHeader(403)
				return
			}
			original.PolicyRevision++
		} else {
			w.WriteHeader(404)
			return
		}
		original.IssuedAt = time.Now().UTC()
		original.ExpiresAt = original.IssuedAt.Add(time.Second)
		signed, err := authz.Sign(private, original)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		if r.URL.Path == "/v1/connections" {
			respond(w, 201, protocol.Connection{Address: address, Grant: signed})
		} else {
			respond(w, 200, signed)
		}
	}))
	t.Cleanup(control.Close)
	return &Server{cfg: Config{ControlURL: control.URL}, controlClient: control.Client(), now: time.Now}, &renewals, &denied
}

func TestGatewayRenewsTerminalOverRealTransportAndClosesOnDenial(t *testing.T) {
	ctx, relay := terminalTestRelay(t)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shells atomic.Int32
	node, err := transport.NewServer(ctx, transport.Config{NodeID: "node-test", KeyPath: filepath.Join(t.TempDir(), "node.json"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{ID: "sbx-test", NodeID: "node-test", Project: "project", Generation: 1, Desired: "running", Observed: "running", Readiness: "ready"}, protocol.Service{}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
		Terminal: func(ctx context.Context, _ protocol.Sandbox, _ protocol.TerminalRequest, receive func() (protocol.TerminalMessage, error), send func(protocol.TerminalMessage) error) (protocol.ExecResult, error) {
			shells.Add(1)
			if err := send(protocol.TerminalMessage{Type: "ready"}); err != nil {
				return protocol.ExecResult{}, err
			}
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
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	go func() { _ = node.Run(ctx) }()
	s, renewals, denied := terminalTestControl(t, node.Address(), private)
	stream, initialExpiry, err := s.openTerminal(ctx, fixedToken("gateway-user"), Identity{Subject: "alice", Role: "operator", Project: "project"}, "sbx-test", protocol.TerminalRequest{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if m, err := stream.Receive(); err != nil || m.Type != "ready" {
		t.Fatalf("terminal not ready: %+v %v", m, err)
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for range 12 {
		<-ticker.C
		if err := stream.Send(protocol.TerminalMessage{Type: "input", Data: []byte("same shell")}); err != nil {
			t.Fatal(err)
		}
		if m, err := stream.Receive(); err != nil || string(m.Data) != "same shell" {
			t.Fatalf("terminal interrupted: %+v %v", m, err)
		}
	}
	if !time.Now().After(initialExpiry) || shells.Load() != 1 || renewals.Load() < 2 {
		t.Fatalf("in-place renewal not proven: shells=%d renewals=%d", shells.Load(), renewals.Load())
	}
	denied.Store(true)
	closed := make(chan error, 1)
	go func() { _, err := stream.Receive(); closed <- err }()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("denied renewal retained terminal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("denied renewal did not close terminal")
	}
	select {
	case <-stream.(*ownedTerminal).done:
	case <-time.After(time.Second):
		t.Fatal("gateway renewer did not terminate")
	}
}

func TestGatewayProductionDialDetectsLegacyNode(t *testing.T) {
	ctx, relay := terminalTestRelay(t)
	key := tailcat.NewPrivateKey()
	legacy := &tailcat.Server{Key: key.Private, PresharedKey: key.Public.PresharedKey, Region: relay.Region, Logf: func(string, ...any) {}}
	listener, err := legacy.Listen(ctx, "tcp", ":7443")
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		var size uint32
		if binary.Read(conn, binary.BigEndian, &size) != nil || size > 65536 {
			return
		}
		if _, err := io.CopyN(io.Discard, conn, int64(size)); err != nil {
			return
		}
		response := []byte(`{"ok":true}`)
		if binary.Write(conn, binary.BigEndian, uint32(len(response))) != nil {
			return
		}
		_, _ = conn.Write(response)
		_, _ = io.Copy(io.Discard, conn)
	}()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := terminalTestControl(t, string(legacy.TailcatAddr()), private)
	stream, _, err := s.openTerminal(ctx, fixedToken("gateway-user"), Identity{Subject: "alice", Role: "operator", Project: "project"}, "sbx-test", protocol.TerminalRequest{Cols: 80, Rows: 24})
	if stream != nil || !errors.Is(err, errTerminalRenewalUnsupported) {
		t.Fatalf("legacy node not rejected: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("legacy connection leaked")
	}
}

func TestGatewayProductionDialRejectsConcurrentLegacyNodesWithoutLeak(t *testing.T) {
	const concurrency = 6
	ctx, relay := terminalTestRelay(t)
	key := tailcat.NewPrivateKey()
	legacy := &tailcat.Server{Key: key.Private, PresharedKey: key.Public.PresharedKey, Region: relay.Region, Logf: func(string, ...any) {}}
	listener, err := legacy.Listen(ctx, "tcp", ":7443")
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	defer listener.Close()

	closedErrs := make(chan error, concurrency)
	var serverWG sync.WaitGroup
	serverWG.Add(1)
	go func() {
		defer serverWG.Done()
		for range concurrency {
			conn, err := listener.Accept()
			if err != nil {
				closedErrs <- err
				return
			}
			serverWG.Add(1)
			go func() {
				defer serverWG.Done()
				defer conn.Close()
				// Long deadline ensures connections only close via peer TCP FIN,
				// never by silently hitting a short read timeout.
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				var size uint32
				if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
					closedErrs <- err
					return
				}
				if size > 65536 {
					closedErrs <- errors.New("unexpected header size")
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(size)); err != nil {
					closedErrs <- err
					return
				}
				response := []byte(`{"ok":true}`)
				if err := binary.Write(conn, binary.BigEndian, uint32(len(response))); err != nil {
					closedErrs <- err
					return
				}
				if _, err := conn.Write(response); err != nil {
					closedErrs <- err
					return
				}
				_, err := io.Copy(io.Discard, conn)
				closedErrs <- err
			}()
		}
	}()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/connections" || r.Header.Get("Authorization") != "Bearer gateway-user" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var request protocol.ConnectionRequest
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.SandboxID != "sbx-test" || request.Action != "exec" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		grant := protocol.Grant{
			ID:               protocol.NewID("grant"),
			Actor:            "alice",
			Project:          "project",
			SourcePeerKey:    request.SourcePeerKey,
			TargetNodeID:     "node-test",
			TargetSandboxID:  "sbx-test",
			TargetGeneration: 1,
			Action:           "exec",
			PolicyRevision:   1,
			IssuedAt:         now,
			ExpiresAt:        now.Add(5 * time.Second),
		}
		signed, err := authz.Sign(private, grant)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		respond(w, http.StatusCreated, protocol.Connection{Address: string(legacy.TailcatAddr()), Grant: signed})
	}))
	defer control.Close()
	s := &Server{cfg: Config{ControlURL: control.URL}, controlClient: control.Client(), now: time.Now}

	dialErrs := make(chan error, concurrency)
	var dialWG sync.WaitGroup
	for range concurrency {
		dialWG.Add(1)
		go func() {
			defer dialWG.Done()
			stream, _, err := s.openTerminal(ctx, fixedToken("gateway-user"), Identity{Subject: "alice", Role: "operator", Project: "project"}, "sbx-test", protocol.TerminalRequest{Cols: 80, Rows: 24})
			if stream != nil {
				_ = stream.Close()
				dialErrs <- errors.New("legacy node returned non-nil stream")
				return
			}
			dialErrs <- err
		}()
	}
	dialWG.Wait()
	close(dialErrs)
	for err := range dialErrs {
		if !errors.Is(err, errTerminalRenewalUnsupported) {
			t.Fatalf("concurrent legacy node not rejected: %v", err)
		}
	}

	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for i := range concurrency {
		select {
		case err := <-closedErrs:
			if err != nil {
				t.Fatalf("legacy connection %d did not receive clean EOF: %v", i, err)
			}
		case <-deadline.C:
			t.Fatalf("legacy connection %d leaked under concurrency", i)
		}
	}
	serverWG.Wait()
}
