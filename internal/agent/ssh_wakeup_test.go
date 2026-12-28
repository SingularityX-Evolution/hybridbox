package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type projectionRuntime struct {
	fakeRuntime
	ep     protocol.GuestEndpoint
	writes atomic.Int32
}

func (r *projectionRuntime) Endpoint(context.Context, string) (protocol.GuestEndpoint, error) {
	return r.ep, nil
}

// Run the real management SSH client against a pinned loopback server. Only
// the VM and the guest helper's apply/ack operation are simulated.
func projectionGuest(t *testing.T) *projectionRuntime {
	t.Helper()
	dir := t.TempDir()
	_, host, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(host)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ep := protocol.GuestEndpoint{Address: ln.Addr().String(), User: "sbx", PrivateKeyPath: filepath.Join(dir, "key"), KnownHostsPath: filepath.Join(dir, "known_hosts")}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(ep.PrivateKeyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(ep.KnownHostsPath, []byte(knownhosts.Line([]string{ep.Address}, signer.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rt := &projectionRuntime{ep: ep}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for ch := range channels {
					stream, reqs, err := ch.Accept()
					if err != nil {
						return
					}
					defer stream.Close()
					req, ok := <-reqs
					if !ok || req.Type != "exec" {
						return
					}
					req.Reply(true, nil)
					var apply guest.Request
					if json.NewDecoder(stream).Decode(&apply) != nil || apply.Action != "ssh-keys-apply" || apply.SSHKeys == nil || apply.BootID != apply.SSHKeys.BootID {
						return
					}
					p := *apply.SSHKeys
					if p.Digest != protocol.SSHDigest(p.Keys) {
						return
					}
					rt.writes.Add(1)
					p.Keys = nil
					json.NewEncoder(stream).Encode(guest.Reply{SSHState: &p})
					stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					stream.Close()
				}
			}()
		}
	}()
	return rt
}

func TestSSHEventProjection(t *testing.T) {
	testSSHProjection(t, false)
}

func TestSSHLegacyAndDisconnectedPolling(t *testing.T) {
	testSSHProjection(t, true)
}

func testSSHProjection(t *testing.T, fallback bool) {
	h := startE2EHarness(t, "")
	rt := projectionGuest(t)
	a := h.newAgent(t, rt)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	a.transport, err = transport.NewServer(ctx, transport.Config{NodeID: h.nodeID, KeyPath: filepath.Join(h.nodeDir, "transport.json"), Region: relay.Region, GrantPublicKey: a.public, Lookup: a.lookup, Authorize: a.authorize, Dial: a.dial})
	if err != nil {
		t.Fatal(err)
	}
	defer a.transport.Close()
	if err := a.sync(ctx); err != nil {
		t.Fatal(err)
	}
	box := protocol.Sandbox{Name: "ssh-vm", NodeID: h.nodeID, Runtime: "mac-vz", Environment: h.armRecipe, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4}, NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled}}
	var op protocol.Operation
	if err := h.userClient.Do(ctx, "POST", "/v1/sandboxes", box, &op, "ssh-create"); err != nil {
		t.Fatal(err)
	}
	state := protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-test"}
	a.pending[op.ID] = protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: state}
	a.local[op.SandboxID] = observed{Revision: 1, Generation: 1, State: state}
	a.cfg.PollInterval = time.Minute
	interval := time.Minute
	var polls, commands atomic.Int32
	var pause atomic.Bool
	inFlight, release := make(chan struct{}), make(chan struct{})
	// Count actual long polls and refreshes, and model an older controller
	// returning only the original cursor followed by an event route outage.
	handler := h.ctrl.Handler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/self/events":
			n := polls.Add(1)
			if fallback {
				if n == 1 {
					json.NewEncoder(w).Encode(protocol.NodeEvents{})
				} else {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				}
				return
			}
		case "/v1/nodes/self/commands":
			commands.Add(1)
			if pause.CompareAndSwap(true, false) {
				close(inFlight)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS, err = h.ctrl.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	defer server.Close()
	h.nodeCfg.URL = server.URL
	a.control, err = client.New(h.nodeCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.control.Close()
	// Match configureM2 startup ordering before the watcher shares this client.
	a.installReportBudgetTransport()
	if fallback {
		a.cfg.PollInterval = 80 * time.Millisecond
		interval = 60 * time.Millisecond
	}
	a.eventsWake = make(chan struct{}, 1)
	wake := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- a.syncLoop(ctx, wake, nil, interval) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-wake:
	case <-time.After(3 * time.Second):
		t.Fatal("initial sync timed out")
	}
	if d, fresh := a.snapshot(); !fresh || len(d.SSHTargets) != 0 || !d.SupportsSSHAccessV1 {
		t.Fatal("expected empty SSH inventory")
	}
	path := "/v1/sandboxes/" + op.SandboxID + "/ssh/keys"
	mutate := func(suffix string, body any) protocol.SSHKeyList {
		t.Helper()
		var list protocol.SSHKeyList
		if err := h.userClient.Do(ctx, "POST", path+suffix, body, &list, ""); err != nil {
			t.Fatal(err)
		}
		return list
	}
	check := func(start time.Time, rev int64, limit time.Duration) {
		t.Helper()
		for {
			var got protocol.SSHKeyList
			if err := h.userClient.Do(ctx, "GET", path, nil, &got, ""); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(start); elapsed >= limit {
				t.Fatalf("revision %d, applied %d after %s", rev, got.AppliedRevision, elapsed)
			} else if got.AppliedRevision == rev {
				t.Logf("revision %d applied after %s", rev, elapsed)
				return
			}
			time.Sleep(3 * time.Millisecond)
		}
	}
	add := func(rev int64) protocol.SSHKeyList {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return mutate("", protocol.SSHAdd{ExpectedRevision: rev, Keys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}})
	}
	start := time.Now()
	first := add(0)
	if fallback {
		check(start, 1, 3*time.Second)
		if polls.Load() < 2 || commands.Load() < 2 {
			t.Fatal("missing legacy poll, disconnect or periodic refresh")
		}
		return
	}
	check(start, 1, 500*time.Millisecond)
	start = time.Now()
	mutate("/remove", protocol.SSHRemove{KeyID: first.Keys[0].ID})
	check(start, 2, 500*time.Millisecond)
	if rt.writes.Load() != 2 {
		t.Fatal("expected both apply and purge")
	}
	if polls.Load() < 2 {
		t.Fatal("missing real event polls")
	}
	before := commands.Load()
	// Hold one refresh open while seven further revisions commit. The
	// single buffered dirty signal must retain the tail without a backlog.
	pause.Store(true)
	add(2)
	select {
	case <-inFlight:
	case <-time.After(time.Second):
		t.Fatal("no refresh for burst")
	}
	for i := int64(3); i < 10; i++ {
		add(i)
	}
	close(release)
	check(time.Now(), 10, 500*time.Millisecond)
	if writes := rt.writes.Load() - 2; writes != 1 || commands.Load()-before > 3 {
		t.Fatalf("no coalescing: %d guest writes", writes)
	}
	t.Logf("8 additions during blocked refresh, %d guest writes", rt.writes.Load()-2)
}
