package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestEgressAuthorizationTracksRevocationGenerationAndPolicyAge(t *testing.T) {
	a, _, _, c := fixture(t)
	if !a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("current sandbox denied")
	}
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation+1) {
		t.Fatal("wrong generation allowed")
	}
	a.desired.Sandboxes[0].AccessRevoked = true
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("revoked sandbox allowed")
	}
	a.desired.Sandboxes[0].AccessRevoked = false
	a.desired.Sandboxes[0].Desired = "stopped"
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("stopping sandbox allowed")
	}
	a.desired.Sandboxes[0].Desired = "running"
	a.refreshed = time.Now().Add(-policyTTL - time.Second)
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("stale policy allowed")
	}
}

func TestEgressPolicyRequiresPrivateKnownConfiguration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	for _, body := range []string{`{"deny_cidrs":["bad"]}`, `{"allow_private":true}`} {
		os.WriteFile(p, []byte(body), 0600)
		if _, err := loadEgressPolicy(p); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	os.WriteFile(p, []byte(`{"deny_hosts":["example.com"],"deny_cidrs":["8.8.8.8/32"]}`), 0600)
	policy, err := loadEgressPolicy(p)
	if err != nil || len(policy.prefixes) != 1 {
		t.Fatalf("valid policy failed %v", err)
	}
	os.Chmod(p, 0644)
	if _, err := loadEgressPolicy(p); err == nil {
		t.Fatal("publicly readable policy accepted")
	}
}

func TestEgressEnvironmentDoesNotMutateCaller(t *testing.T) {
	in := map[string]string{"OTHER": "keep", "https_proxy": ""}
	got := egressEnvironment(in)
	if got["ALL_PROXY"] != "socks5h://127.0.0.1:3128" || got["NODE_USE_ENV_PROXY"] != "1" || got["http_proxy"] != guestProxyURL || got["https_proxy"] != "" || got["OTHER"] != "keep" || len(in) != 2 {
		t.Fatal("incorrect proxy defaults")
	}
}

func TestExplicitStopResolvesPendingAllocationEvenIfStopped(t *testing.T) {
	a, rt, _, c := fixture(t)
	c.Operation.Action = "stop"
	c.Sandbox.Desired = "stopped"
	a.desired.Commands = []protocol.Command{c}
	a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
	rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "stopped", Reason: "AllocationPending"}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.stops != 1 {
		t.Fatalf("pending cancellation skipped: %d stops", rt.stops)
	}
}

func TestEgressCreatorNoHostFallback(t *testing.T) {
	a, b, stop := reviewEgressAgent(t)
	defer stop()
	b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", AllowPublicInternet: true}
	a.desired.Sandboxes = []protocol.Sandbox{b}
	if !a.usesEgressProxy(b) {
		t.Fatal("guest proxy missing")
	}
	if err := a.ensureEgress(t.Context(), b, protocol.GuestEndpoint{}, "boot"); err == nil || err.Error() != "creator transport unavailable" {
		t.Fatalf("missing transport did not fail closed: %v", err)
	}
	assertReviewEgressClean(t, a)
	if s, err := egress.Start(t.Context(), egress.Config{Policy: b.NetworkPolicy}); err == nil {
		s.Close()
		t.Fatal("host proxy accepted creator policy")
	}
	b.Runtime = "linux-firecracker"
	if err := a.ensureEgress(t.Context(), b, protocol.GuestEndpoint{}, "boot"); err == nil {
		t.Fatal("host-routed Firecracker policy accepted")
	}
}

func TestEgressCreatorGuestWithoutComputeDNS(t *testing.T) {
	var calls atomic.Int32
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, net.ErrClosed
	}}
	defer func() { net.DefaultResolver = previous }()
	dir, err := os.MkdirTemp("/tmp", "hbx-no-dns-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	const request = "CONNECT host-away.example:443 HTTP/1.1\r\nHost: host-away.example:443\r\n\r\n"
	for _, deny := range []bool{false, true} {
		path := filepath.Join(dir, "proxy.sock")
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		remote, wire := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- egress.ForwardCreator(ctx, l, func(context.Context) (net.Conn, error) {
				if deny {
					return nil, net.ErrClosed
				}
				return wire, nil
			})
		}()
		guest, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = guest.SetDeadline(time.Now().Add(time.Second))
		_ = remote.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(guest, request)
		if !deny {
			var n uint16
			if err = binary.Read(remote, binary.BigEndian, &n); err != nil || int(n) != len(request) {
				t.Fatalf("unexpected frame length %d: %v", n, err)
			}
			buf := make([]byte, n)
			if _, err = io.ReadFull(remote, buf); err != nil || string(buf) != request {
				t.Fatal("target mutated on compute")
			}
		}
		remote.Close()
		reader := bufio.NewReader(guest)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil || resp.StatusCode != 503 || resp.Header.Get("X-HBX-Egress-Error") != "creator_daemon_unreachable" {
			t.Fatalf("missing offline response: %v", err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n == 0 || n != resp.ContentLength {
			t.Fatalf("incomplete offline response: %v", err)
		}
		if _, err = reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("failure path did not close guest")
		}
		guest.Close()
		wire.Close()
		cancel()
		<-done
	}
	if calls.Load() != 0 {
		t.Fatal("compute resolved destination")
	}
	t.Logf("compute DNS resolver calls = %d", calls.Load())
}

func TestEgressCreatorGrantSnapshot(t *testing.T) {
	a, _, _, _ := fixture(t)
	g := protocol.Grant{ID: "grant-one", SourceLeaseEpoch: 7}
	a.desired.LeaseEpoch = 7
	if !a.creatorGrantActive(g) {
		t.Fatal("active grant refused")
	}
	a.desired.RevokedGrants = []string{g.ID}
	if a.creatorGrantActive(g) {
		t.Fatal("revoked grant active")
	}
	a.desired.RevokedGrants = nil
	a.desired.LeaseEpoch++
	if a.creatorGrantActive(g) {
		t.Fatal("old lease resumed")
	}
}

// A compromised creator continues sending valid pulses and never closes
// voluntarily. Both a local revocation and an independent control rejection
// must fence the actual guest stream without waiting for normal polling.
func TestEgressCreatorIgnoresRevoke(t *testing.T) {
	for _, mode := range []string{"desired", "denied", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			a, _, _, cmd := fixture(t)
			g := protocol.Grant{ID: "live-grant", TargetNodeID: "creator", TargetSandboxID: cmd.Sandbox.ID, Action: "egress", ExpiresAt: time.Now().UTC().Add(time.Minute)}
			var revoked atomic.Bool
			var checks atomic.Int32
			h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req egress.CheckRequest
				if r.Method != "POST" || r.URL.Path != "/v1/egress/grants/check" || json.NewDecoder(r.Body).Decode(&req) != nil || req.GrantID != g.ID || req.NodeID != g.TargetNodeID || req.SandboxID != g.TargetSandboxID {
					t.Error("incorrect compute grant check")
					w.WriteHeader(400)
					return
				}
				checks.Add(1)
				if revoked.Load() {
					if mode == "timeout" {
						select {
						case <-r.Context().Done():
						case <-time.After(time.Second):
						}
						return
					}
					w.WriteHeader(403)
					return
				}
				_ = json.NewEncoder(w).Encode(egress.CheckResult{Grant: g})
			}))
			defer h.Close()
			dir, err := os.MkdirTemp("/tmp", "hbx-monitor-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			ca := filepath.Join(dir, "ca")
			if err := client.WritePrivateFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw})); err != nil {
				t.Fatal(err)
			}
			a.control, err = client.New(client.Config{URL: h.URL, CAFile: ca})
			if err != nil {
				t.Fatal(err)
			}
			defer a.control.Close()
			path := filepath.Join(dir, "stream.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err = os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
			defer stop()
			wire, peer := net.Pipe()
			defer peer.Close()
			watchDone := make(chan struct{})
			go func() {
				_ = egress.ForwardCreator(ctx, listener, func(parent context.Context) (net.Conn, error) {
					stream, cancel := context.WithCancel(parent)
					c := &creatorConn{Conn: wire, cancel: cancel}
					go func() { defer close(watchDone); a.watchCreatorGrant(stream, g, c) }()
					return c, nil
				})
			}()
			guest, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer guest.Close()
			peerDone := make(chan struct{})
			go func() {
				defer close(peerDone)
				tick := time.NewTicker(50 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
						if _, err := peer.Write([]byte{0, 0}); err != nil {
							return
						}
					}
				}
			}()
			// Consume the compute side's pulses. No application data is required.
			go func() { _, _ = io.Copy(io.Discard, peer) }()
			select {
			case <-watchDone:
				t.Fatal("unrevoked stream closed")
			case <-time.After(370 * time.Millisecond):
			}
			if checks.Load() == 0 {
				t.Fatal("no independent compute recheck")
			}
			start := time.Now()
			if mode == "desired" {
				a.mu.Lock()
				a.desired.RevokedGrants = []string{g.ID}
				a.mu.Unlock()
				if a.creatorGrantActive(g) {
					t.Fatal("snapshot revocation not effective immediately")
				}
			} else {
				revoked.Store(true)
			}
			deadline := start.Add(900 * time.Millisecond)
			_ = guest.SetReadDeadline(deadline)
			if _, err := guest.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("expected guest EOF: %v", err)
			}
			for _, done := range []chan struct{}{watchDone, peerDone} {
				select {
				case <-done:
				case <-time.After(time.Until(deadline)):
					t.Fatal("watcher or peer still active")
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("late revocation")
			}
			t.Logf("uncooperative creator fenced by %s in %v", mode, time.Since(start))
		})
	}
}
