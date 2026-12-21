package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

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
	if got["http_proxy"] != guestProxyURL || got["https_proxy"] != "" || got["OTHER"] != "keep" || len(in) != 2 {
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
		if _, err = guest.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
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
