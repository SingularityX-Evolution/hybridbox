package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

func TestEgressCreatorPolicyScope(t *testing.T) {
	f := newFixture(t, "operator")
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	n := protocol.Node{ID: "creator", Role: protocol.NodeRoleEgressOnly, ComputeQuota: new(int), Project: "poc", Owner: "alice", LastSeen: now, Address: "private-address", PeerKey: "private-peer"}
	b := protocol.Sandbox{NodeID: "compute", Owner: "alice", Project: "poc", Runtime: "mac-vz", NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: n.ID, AllowPublicInternet: true}}
	a := actor{subject: "alice", project: "poc"}
	check := func(n protocol.Node, b protocol.Sandbox, want bool) {
		t.Helper()
		if err := put(f.s.store.db, "node", n.ID, n); err != nil {
			t.Fatal(err)
		}
		if err := f.s.egress.ValidateEgressPolicy(f.s.store.db, a, b); (err == nil) != want {
			t.Fatalf("admission got %v want allowed=%v", err, want)
		}
	}
	check(n, b, true)
	for _, change := range []func(*protocol.Node){
		func(n *protocol.Node) { n.Project = "other" },
		func(n *protocol.Node) { n.Owner = "bob" },
		func(n *protocol.Node) { n.Revoked = true },
		func(n *protocol.Node) { n.Role = protocol.NodeRoleCompute },
		func(n *protocol.Node) { n.ComputeQuota = nil },
	} {
		bad := n
		change(&bad)
		check(bad, b, false)
	}
	b.Runtime = "linux-firecracker"
	check(n, b, false)
	n.LastSeen = now.Add(-egress.NodeTimeout)
	b.NetworkPolicy.AllowPublicInternet = false
	b.NetworkPolicy.ProxyPublicWeb = true
	other := n
	other.Owner = "bob"
	check(other, b, false)
	if e, ok := f.s.egress.ValidateEgressPolicy(f.s.store.db, a, b).(*apiError); !ok || e.status != 403 {
		t.Fatal("foreign daemon disclosed feature status")
	}
	check(n, b, false)
	if err := put(f.s.store.db, "egress-session", n.ID, daemonLease{Features: []string{"proxy_public_web"}}); err != nil {
		t.Fatal(err)
	}
	check(n, b, true)
	status, raw := f.request(f.client, f.bob, "POST", "/v1/egress/nodes", "", map[string]any{"node_id": "other", "proxy_kind": "http", "url": "http://user:pass@127.0.0.1:7890"})
	if status != 400 || bytes.Contains(raw, []byte("pass")) {
		t.Fatal("private upstream fields were accepted or reflected")
	}
}

func TestCatalogCreatorSessionsArePersonal(t *testing.T) {
	f := newFixture(t, "operator")
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	for _, id := range []string{"mine", "other", "stale", "revoked", "relay"} {
		n := protocol.Node{ID: id, Project: "poc", Owner: "alice", Role: protocol.NodeRoleEgressOnly, ComputeQuota: new(int), LastSeen: now, Address: "private", PeerKey: "private", Revoked: id == "revoked"}
		if id == "other" {
			n.Owner = "bob"
		}
		if id == "relay" {
			n.OwnerKind = "project"
		}
		if err := put(f.s.store.db, "node", id, n); err != nil {
			t.Fatal(err)
		}
		if err := put(f.s.store.db, "egress-session", id, daemonLease{Streaming: id == "stale", Features: []string{"proxy_public_web"}}); err != nil {
			t.Fatal(err)
		}
	}
	status, raw := f.request(f.client, f.alice, "GET", "/v1/catalog", "", nil)
	ids := decode[protocol.Catalog](t, status, raw, 200).OnlineCreatorIDs
	if len(ids) != 1 || ids[0] != "mine" {
		t.Fatalf("unexpected live creators: %v", ids)
	}
}

func isolateEgressRelay() {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
}

// This child process is deliberately killed in the middle of a live tunnel.
// Its only input from the environment is a temporary directory path.
func TestEgressDaemonProcess(t *testing.T) {
	dir := os.Getenv("HBX_TEST_EGRESS_CHILD")
	if dir == "" {
		return
	}
	isolateEgressRelay()
	load := func(name string) []byte {
		data, err := client.ReadPrivateFile(filepath.Join(dir, name), 65536)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var region tailcfg.DERPRegion
	if json.Unmarshal(load("region"), &region) != nil {
		t.Fatal("region")
	}
	cfg, err := client.Load(filepath.Join(dir, "client"))
	if err != nil {
		t.Fatal(err)
	}
	cc, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	upstream, err := egress.ParseUpstream(string(load("proxy")))
	if err != nil {
		t.Fatal(err)
	}
	daemon := egress.Daemon{Control: cc, NodeID: "creator", Region: &region, KeyPath: filepath.Join(dir, "creator-key"), Upstream: upstream}
	// Directory publication precedes delivery of the heartbeat reply. Only
	// the daemon can attest that its generation has actually opened admission.
	daemon.Accepted = func(instance string) {
		if err := os.WriteFile(filepath.Join(dir, "ready-"+instance), nil, 0600); err != nil {
			t.Error(err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := daemon.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

type egressCheckObserver struct {
	http.ResponseWriter
	grantID string
	checked chan<- string
}

func (w egressCheckObserver) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if status == http.StatusOK {
		// Never block control or queue an admission check for a later probe.
		select {
		case w.checked <- w.grantID:
		default:
		}
	}
}

// OIDC creator, mTLS compute, signed grant, loopback DERP/WireGuard and
// private guest socket. The HTTP fixture substitutes for a local Clash port.
func TestEgressEncryptedRevocationAndDaemonKill(t *testing.T) {
	testEncryptedCutoff(t, 0, []string{"revoke", "lease", "lost_reply", "kill"})
}
func TestCreatorSessionKill(t *testing.T) {
	testEncryptedCutoff(t, 0, []string{"revoke", "kill"})
}
func TestEgressEncryptedRevocationHeartbeatGap(t *testing.T) {
	testEncryptedCutoff(t, 0, []string{"revoke", "delayed_lease", "lost_reply", "kill"})
}
func TestEgressEncryptedDaemonTerm(t *testing.T) {
	testEncryptedCutoff(t, 0, []string{"term"})
}
func TestEncryptedComputeJitterAndReset(t *testing.T) {
	testEncryptedCutoff(t, 320*time.Millisecond, []string{"revoke", "reset", "socks", "lease", "lost_reply", "kill"})
	testEncryptedCutoff(t, 250*time.Millisecond, []string{"term"})
}
func testEncryptedCutoff(t *testing.T, jitter time.Duration, actions []string) {
	isolateEgressRelay()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	phase, started := "startup", time.Now()
	setup, timings := diag.CaptureTimings(ctx)
	defer func() {
		if !t.Failed() {
			return
		}
		t.Logf("egress phase=%s elapsed_us=%d", phase, time.Since(started).Microseconds())
		for _, e := range timings() {
			t.Logf("stage=%s reason=%s at_us=%d duration_us=%d", e.Stage, e.Reason, e.AtUS, e.DurationUS)
		}
	}()
	diag.Mark(setup, "boot")
	relay, err := transport.NewLocalRelay(setup, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	workloadNode(t, f, n, device)
	dir, err := os.MkdirTemp("/tmp", "hbx-egress-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	pub := f.s.grantKey.Public().(ed25519.PublicKey)
	source, err := transport.NewServer(ctx, transport.Config{NodeID: n.ID, KeyPath: filepath.Join(dir, "compute-key"), Region: relay.Region, GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, errors.New("unavailable")
		},
		Authorize: func(context.Context, protocol.Grant) error { return errors.New("unavailable") }})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	status, raw := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Address: source.Address(), PeerKey: source.PeerKey()})
	decode[protocol.ReportReceipt](t, status, raw, 200)
	upstreamClosed := make(chan struct{}, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "destination.example:443" || r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			t.Error("wrong creator CONNECT or authentication")
			w.WriteHeader(403)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { c.Close(); upstreamClosed <- struct{}{} }()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		_, _ = io.Copy(c, rw.Reader)
	}))
	defer proxy.Close()
	region, _ := json.Marshal(relay.Region)
	for name, data := range map[string][]byte{"ca": f.s.caPEM, "region": region, "proxy": []byte(strings.Replace(proxy.URL, "://", "://user:pass@", 1))} {
		if err = client.WritePrivateFile(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	// Inspect the actual daemon-to-control HTTP requests over pinned TLS.
	checked := make(chan string)
	// Drop a real committed heartbeat reply. No subsequent write is legal
	// without a successful offline directory observation and a fresh instance.
	legacy := slices.Contains(actions, "lost_reply")
	if !legacy {
		// Exercise both signal paths with unrelated grant history in the store.
		if err := f.s.tx(func(tx *storeTx) error {
			now := f.s.now().UTC()
			for range 512 {
				g := protocol.Grant{ID: protocol.NewID("grant"), Project: n.Project, Action: "exec", IssuedAt: now.Add(-time.Minute), ExpiresAt: now}
				if err := put(tx, "grant", g.ID, g); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	var drop, disconnected, committed atomic.Bool
	var lostInstance, registering atomic.Value
	var pauseHeartbeat, heartbeatCanceled atomic.Bool
	resume := make(chan struct{})
	ready := func(id string) bool {
		if id == "" || id != registering.Load() {
			return false
		}
		_, err := os.Stat(filepath.Join(dir, "ready-"+id))
		return err == nil
	}
	creatorAPI := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Proxy-Authorization") != "" || bytes.Contains(raw, []byte("user:pass")) || bytes.Contains(raw, []byte("dXNlcjpwYXNz")) || bytes.Contains(raw, []byte(proxy.URL)) {
			t.Error("creator request contained private proxy data")
			w.WriteHeader(400)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if r.URL.Path == protocol.CreatorSessionPath {
			if legacy {
				t.Error("unexpected upgrade on legacy control")
			}
			f.s.Handler().ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/v1/egress/nodes" {
			if legacy && r.Method == "GET" && !pauseHeartbeat.Load() && !committed.Load() {
				rr := httptest.NewRecorder()
				f.s.Handler().ServeHTTP(rr, r)
				var directory egress.Directory
				if json.Unmarshal(rr.Body.Bytes(), &directory) != nil {
					t.Error("invalid directory")
				}
				directory.CreatorSession = false
				write(w, rr.Code, directory)
				return
			}
			// Simulate a descheduled control handler before heartbeat commit.
			// Let the real watchdog expire and hold recovery reads until the
			// test observes the grant decision during this gap.
			if pauseHeartbeat.Load() {
				if r.Method == "POST" {
					select {
					case <-r.Context().Done():
						heartbeatCanceled.Store(true)
					case <-ctx.Done():
					}
					return
				}
				select {
				case <-r.Context().Done():
					return
				case <-resume:
				}
			}
			if r.Method == "POST" {
				var reg egress.Registration
				if json.Unmarshal(raw, &reg) != nil || !protocol.ValidID(reg.InstanceID) {
					t.Error("invalid registration")
					return
				}
				registering.Store(reg.InstanceID)
			}
			if r.Method == "POST" && drop.CompareAndSwap(true, false) {
				var reg egress.Registration
				if json.Unmarshal(raw, &reg) != nil {
					t.Error("registration")
					return
				}
				lostInstance.Store(reg.InstanceID)
				rr := httptest.NewRecorder()
				f.s.Handler().ServeHTTP(rr, r)
				if rr.Code != 200 {
					t.Error("heartbeat did not commit")
					return
				}
				committed.Store(true)
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
				return
			}
			if committed.Load() && r.Method == "GET" {
				rr := httptest.NewRecorder()
				f.s.Handler().ServeHTTP(rr, r)
				var dir egress.Directory
				if json.Unmarshal(rr.Body.Bytes(), &dir) == nil && len(dir.Nodes) == 1 && dir.Nodes[0].Status.State == "disconnected" {
					disconnected.Store(true)
				}
				w.WriteHeader(rr.Code)
				_, _ = w.Write(rr.Body.Bytes())
				return
			}
			if committed.Load() && r.Method == "POST" {
				var reg egress.Registration
				if !disconnected.Load() || json.Unmarshal(raw, &reg) != nil || reg.InstanceID == lostInstance.Load() {
					t.Error("unfenced write after lost response")
				}
			}
		}
		if r.URL.Path == "/v1/egress/grants/check" {
			var check egress.CheckRequest
			if json.Unmarshal(raw, &check) == nil && check.GrantID != "" {
				w = egressCheckObserver{ResponseWriter: w, grantID: check.GrantID, checked: checked}
			}
		}
		f.s.Handler().ServeHTTP(w, r)
	}))
	creatorAPI.TLS, err = f.s.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	creatorAPI.StartTLS()
	defer creatorAPI.Close()
	if err = client.Save(filepath.Join(dir, "client"), client.Config{URL: creatorAPI.URL, Token: f.alice, CAFile: filepath.Join(dir, "ca")}); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEgressDaemonProcess$")
	child.Env = append(os.Environ(), "HBX_TEST_EGRESS_CHILD="+dir)
	var logs bytes.Buffer
	child.Stdout, child.Stderr = &logs, &logs
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
		if strings.Contains(logs.String(), "user:pass") || strings.Contains(logs.String(), "dXNlcjpwYXNz") {
			t.Error("creator logs leaked upstream credentials")
		}
	}()
	waitCreator := func(timeout time.Duration) {
		t.Helper()
		// Consume any old acknowledgement. A heartbeat may have expired
		// while the previous stream was closing. Only poll the directory,
		// never retry grant issuance or a failed stream.
		if id, _ := registering.Load().(string); legacy && id != "" {
			if err := os.Remove(filepath.Join(dir, "ready-"+id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		for deadline := time.Now().Add(timeout); ; {
			if !legacy {
				f.s.mu.Lock()
				if c := f.s.creators["creator"]; c != nil {
					registering.Store(c.instance)
				}
				f.s.mu.Unlock()
			}
			id, _ := registering.Load().(string)
			status, raw := f.request(f.client, f.alice, "GET", "/v1/egress/nodes", "", nil)
			directory := decode[egress.Directory](t, status, raw, 200)
			if len(directory.Nodes) == 1 && ready(id) && directory.Nodes[0].Status.State == "connected" {
				node := directory.Nodes[0]
				if node.NodeID != "creator" || node.Role != protocol.NodeRoleEgressOnly || node.ComputeQuota != 0 || node.Status.ProxyKind != "http" || bytes.Contains(raw, []byte("pass")) || bytes.Contains(raw, []byte("address")) {
					t.Fatal("invalid or sensitive creator status")
				}
				if !committed.Load() || disconnected.Load() && id != lostInstance.Load() {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("no connected creator with a fresh accepted heartbeat")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	diag.Mark(setup, "first_register")
	waitCreator(12 * time.Second)
	diag.Mark(setup, "ready")
	b := spec(n.ID, "creator-test")
	b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "creator-sandbox", b)
	op := decode[protocol.Operation](t, status, raw, 202)
	req := egress.GrantRequest{SandboxID: op.SandboxID, Generation: 1, NodeID: "creator", SourcePeerKey: source.PeerKey()}
	if status, _ = f.request(f.client, f.alice, "POST", "/v1/egress/grants", "", req); status != 403 {
		t.Fatal("user impersonated compute")
	}
	bad := req
	bad.Generation++
	if status, _ = f.request(device, "", "POST", "/v1/egress/grants", "", bad); status != 403 {
		t.Fatal("wrong generation allowed")
	}
	var peer *transport.Client
	// Exercise the managed compute lease in addition to a legacy device.
	// The daemon can start a heartbeat transaction on the same pinned
	// PostgreSQL connection before this query has consumed its row.
	f.s.mu.Lock()
	compute, err := get[protocol.Node](f.s.store.db, "node", n.ID)
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	lease := protocol.NodeLease{InstanceID: "compute-instance", Epoch: 7}
	renew := func(until time.Time) {
		t.Helper()
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		compute.OwnerKind, compute.Owner = "project", f.cfg.Project
		lease.ExpiresAt = until
		if err := put(f.s.store.db, "node", compute.ID, compute); err != nil {
			t.Fatal(err)
		}
		if err := put(f.s.store.db, "node-lease", compute.ID, lease); err != nil {
			t.Fatal(err)
		}
	}
	var peerEpoch int64
	for _, action := range actions {
		phase, started = action, time.Now()
		streamCtx, snapshot := diag.CaptureTimings(ctx)
		timings = snapshot
		pathGrant := "/v1/egress/grants"
		if action != "revoke" {
			renew(time.Now().Add(30 * time.Second))
			if status, _ := f.request(device, "", "POST", pathGrant, "", req); status != 409 {
				t.Fatal("missing lease accepted")
			}
			pathGrant += "?instance_id=compute-instance&lease_epoch=7"
		}
		if action == "delayed_lease" {
			pauseHeartbeat.Store(true)
			for deadline := time.Now().Add(5 * time.Second); ; {
				status, raw := f.request(f.client, f.alice, "GET", "/v1/egress/nodes", "", nil)
				nodes := decode[egress.Directory](t, status, raw, 200).Nodes
				if heartbeatCanceled.Load() && len(nodes) == 1 && nodes[0].NodeID == req.NodeID && nodes[0].Status.State == "disconnected" {
					age := time.Since(nodes[0].Status.UpdatedAt)
					if age < egress.NodeTimeout {
						t.Fatalf("creator expired early at %v", age)
					}
					t.Logf("canceled heartbeat, creator offline at age %v", age)
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("creator did not expire during the heartbeat gap")
				}
				time.Sleep(20 * time.Millisecond)
			}
			// The old grant was revoked, but even a new grant with a valid
			// compute lease must be denied while the creator is offline.
			status, raw := f.request(device, "", "POST", pathGrant, "", req)
			if decode[protocol.APIError](t, status, raw, 503).Code != "creator_daemon_offline" {
				t.Fatal("unexpected offline grant decision")
			}
			pauseHeartbeat.Store(false)
			close(resume)
		}
		// Keep reset/SOCKS adjacent. The lost-reply recovery below already
		// waits for a new accepted instance before the kill probe.
		if action == "kill" && !legacy {
			// Drop the dedicated control socket before the final kill probe.
			// Require a new generation just as after a lost legacy response.
			f.s.mu.Lock()
			old := f.s.creators[req.NodeID]
			if old != nil {
				old.cancel()
			}
			f.s.mu.Unlock()
			if old == nil {
				t.Fatal("missing creator session")
			}
			for deadline := time.Now().Add(5 * time.Second); ; {
				f.s.mu.Lock()
				current := f.s.creators[req.NodeID]
				f.s.mu.Unlock()
				if current != nil && current != old {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("session did not reconnect")
				}
				time.Sleep(10 * time.Millisecond)
			}
			waitCreator(5 * time.Second)
		}
		if action != "socks" && action != "kill" {
			diag.Mark(streamCtx, "wait_ready")
			waitCreator(5 * time.Second)
		}
		diag.Mark(streamCtx, "admission")
		status, raw = f.request(device, "", "POST", pathGrant, "", req)
		conn := decode[protocol.Connection](t, status, raw, 201)
		g, err := authz.Verify(pub, conn.Grant, time.Now())
		if err != nil || g.SourceNodeID != n.ID || g.TargetNodeID != "creator" || g.TargetGeneration != 1 || g.TargetSandboxID != op.SandboxID || g.Actor != "alice" || g.Action != "egress" || bytes.Contains(raw, []byte("user:pass")) {
			t.Fatal("incorrect grant scope or leaked credentials")
		}
		// The independent compute check must prove the mTLS node, lease,
		// sandbox, creator and grant, and must not disclose sandbox state.
		pathCheck := strings.Replace(pathGrant, "/grants", "/grants/check", 1)
		check := egress.CheckRequest{NodeID: req.NodeID, SandboxID: req.SandboxID, GrantID: g.ID}
		status, raw = f.request(device, "", "POST", pathCheck, "", check)
		result := decode[egress.CheckResult](t, status, raw, 200)
		if result.Grant != g || result.Sandbox.ID != "" {
			t.Fatal("wrong compute authorization result")
		}
		if action != "revoke" {
			if status, _ := f.request(device, "", "POST", "/v1/egress/grants/check", "", check); status != 403 {
				t.Fatal("missing lease proof")
			}
		}
		badCheck := check
		badCheck.GrantID = ""
		if status, _ := f.request(device, "", "POST", pathCheck, "", badCheck); status != 403 {
			t.Fatal("compute gained sandbox lookup")
		}
		if (action == "kill" || action == "delayed_lease") && (peerEpoch == 0 || g.TargetLeaseEpoch <= peerEpoch) {
			t.Fatal("target lease did not advance")
		}
		diag.Mark(streamCtx, "ready")
		if peer == nil || peerEpoch != g.TargetLeaseEpoch {
			if peerEpoch != 0 {
				diag.Mark(streamCtx, "reconnect")
			}
			if peer != nil {
				peer.Close()
			}
			peer = source.ClientForLease(conn.Address, g.TargetLeaseEpoch)
			peerEpoch = g.TargetLeaseEpoch
			defer peer.Close()
		}
		path := filepath.Join(dir, action+".sock")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		streamPeer := peer
		opened := make(chan net.Conn, 1)
		delayed := make(chan time.Duration, 1)
		connectedAt := time.Now()
		go func() {
			_ = egress.ForwardCreator(streamCtx, ln, func(parent context.Context) (net.Conn, error) {
				// Use the agent's setup fence. The guest socket deadline does
				// not cancel a transport dial or the admission response read.
				ctx, cancel, wire, err := egress.ConnectCreator(parent, g.ExpiresAt, func(ctx context.Context) (net.Conn, error) {
					return streamPeer.Connect(ctx, conn.Grant)
				})
				if err != nil {
					return nil, err
				}
				context.AfterFunc(parent, cancel)
				if jitter == 0 {
					return wire, nil
				}
				opened <- wire
				first := true
				go egress.WatchComputeGrant(ctx, g, wire, func() bool { return true }, func(ctx context.Context, req egress.CheckRequest, out *egress.CheckResult) error {
					started := time.Now()
					raw, err := json.Marshal(req)
					if err != nil {
						return err
					}
					r, err := http.NewRequestWithContext(ctx, "POST", f.http.URL+pathCheck, bytes.NewReader(raw))
					if err != nil {
						return err
					}
					r.Header.Set("Content-Type", "application/json")
					res, err := device.Do(r)
					if err != nil {
						return err
					}
					defer res.Body.Close()
					if res.StatusCode != 200 {
						return errors.New("denied")
					}
					if err := json.NewDecoder(res.Body).Decode(out); err != nil {
						return err
					}
					if first {
						first = false
						time.Sleep(time.Until(started.Add(jitter)))
						delayed <- time.Since(started)
					}
					return nil
				})
				return wire, nil
			})
		}()
		guest, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer guest.Close()
		_ = guest.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(guest)
		if action == "socks" {
			exchange := func(request, reply string) {
				t.Helper()
				if _, err := io.WriteString(guest, request); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, len(reply))
				if _, err := io.ReadFull(br, b); err != nil || string(b) != reply {
					t.Fatalf("SOCKS after reset: %v", err)
				}
			}
			exchange("\x05\x01\x00", "\x05\x00")
			exchange("\x05\x01\x00\x03\x13destination.example\x01\xbb", "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
			_, err = io.WriteString(guest, "hello")
			if err != nil {
				t.Fatal(err)
			}
		} else {
			_, err = io.WriteString(guest, "CONNECT destination.example:443 HTTP/1.1\r\nHost: destination.example:443\r\n\r\nhello")
			if err != nil {
				t.Fatal(err)
			}
			readStart := time.Now()
			resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
			diag.Record(streamCtx, "connect", readStart, err, 0)
			if err != nil {
				t.Fatalf("CONNECT failed: %s", diag.Reason(err))
			}
			if resp.StatusCode != 200 {
				t.Fatalf("CONNECT status %d", resp.StatusCode)
			}
		}
		buf := make([]byte, 5)
		if _, err = io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("encrypted round trip failed: %v", err)
		}
		if action == "socks" {
			elapsed := time.Since(connectedAt)
			if elapsed >= 2*time.Second {
				t.Fatalf("SOCKS after reset stalled for %v", elapsed)
			}
			t.Logf("SOCKS after reset echoed in %v", elapsed)
		}
		// Wait for a real daemon recheck of this idle stream. The longer
		// idle interval is covered under virtual time in the egress tests.
		select {
		case id := <-checked:
			if id != g.ID {
				t.Fatalf("%s: daemon rechecked a different grant", action)
			}
		case <-upstreamClosed:
			t.Fatalf("%s: upstream closed before daemon recheck", action)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: no successful daemon recheck", action)
		}
		if jitter > 0 {
			select {
			case duration := <-delayed:
				t.Logf("%s compute check %v", action, duration)
			case <-time.After(time.Second):
				t.Fatal("no injected compute check")
			}
		}
		if _, err = guest.Write([]byte("alive")); err != nil {
			t.Fatalf("%s: write after daemon recheck: %v", action, err)
		}
		if _, err = io.ReadFull(br, buf); err != nil || string(buf) != "alive" {
			t.Fatalf("%s: idle CONNECT failed after daemon recheck: %v", action, err)
		}
		start := time.Now()
		if action == "reset" || action == "socks" {
			(<-opened).Close()
		} else if action == "revoke" {
			status, raw = f.request(f.client, f.alice, "POST", "/v1/egress/revoke", "", map[string]string{"grant_id": g.ID})
			decode[map[string]bool](t, status, raw, 200)
		} else if action == "lease" || action == "delayed_lease" {
			renew(start)
		} else if action == "lost_reply" {
			drop.Store(true)
		} else if action == "term" {
			if err = child.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		} else if err = child.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = guest.SetReadDeadline(start.Add(900 * time.Millisecond))
		if _, err = br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("guest connection still active")
		}
		select {
		case <-upstreamClosed:
		case <-time.After(time.Until(start.Add(900 * time.Millisecond))):
			t.Fatal("upstream still active")
		}
		if elapsed := time.Since(start); elapsed >= 900*time.Millisecond {
			t.Fatalf("%s took %v", action, elapsed)
		} else {
			t.Logf("%s closed guest and upstream in %v", action, elapsed)
		}
		if !legacy && (action == "kill" || action == "term") {
			for {
				status, raw = f.request(device, "", "POST", pathGrant, "", req)
				if status == 503 && decode[protocol.APIError](t, status, raw, 503).Code == "creator_daemon_offline" {
					break
				}
				if status != 201 || time.Since(start) >= 900*time.Millisecond {
					t.Fatalf("offline grant status %d", status)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if elapsed := time.Since(start); elapsed >= 900*time.Millisecond {
				t.Fatalf("grant cutoff took %v", elapsed)
			} else {
				t.Logf("grant cutoff in %v", elapsed)
			}
			// The in-memory fence can deny a queued request before the
			// disconnect transaction has acquired the lock and committed.
			for {
				f.s.mu.Lock()
				revoked, err := get[string](f.s.store.db, "revoked-grant", g.ID)
				f.s.mu.Unlock()
				if err == nil && revoked == g.ID {
					break
				}
				if time.Since(start) >= 900*time.Millisecond {
					t.Fatal("disconnect did not publish the active grant revocation")
				}
				time.Sleep(time.Millisecond)
			}
		}
		if action == "lost_reply" {
			if !committed.Load() {
				t.Fatal("no committed heartbeat")
			}
			peer.Close()
			peer = nil
			waitCreator(5 * time.Second)
		}
		if action == "term" {
			if err = child.Wait(); err != nil {
				t.Fatal("daemon did not terminate cleanly")
			}
		} else if action != "kill" && action != "reset" && action != "socks" {
			if status, _ := f.request(device, "", "POST", pathCheck, "", check); status != 403 {
				t.Fatal("stale compute recheck accepted")
			}
		}
		_ = ln.Close()
	}
	status, raw = f.request(f.client, f.alice, "POST", "/v1/egress/revoke", "", map[string]string{"node_id": "creator"})
	decode[map[string]bool](t, status, raw, 200)
	if status, _ = f.request(device, "", "POST", "/v1/egress/grants?instance_id=compute-instance&lease_epoch=7", "", req); status != 403 {
		t.Fatal("revoked creator issued a grant")
	}
}

func TestEgressOperatorNodeRevokePublishesOnlyLiveProjectGrants(t *testing.T) {
	f := newFixture(t, "operator")
	compute, device := f.readyNode()
	now := time.Now().UTC()
	f.s.now = func() time.Time { return now }
	db := f.s.store.db
	creator := protocol.Node{ID: "creator", Project: compute.Project, Owner: "bob", Role: protocol.NodeRoleEgressOnly, ComputeQuota: new(int)}
	if err := put(db, "node", creator.ID, creator); err != nil {
		t.Fatal(err)
	}
	live := protocol.Grant{ID: "grant-a", Project: compute.Project, Actor: creator.Owner, SourceNodeID: compute.ID, TargetNodeID: creator.ID, Action: "egress", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	another, otherNode, foreign, expired, unrelated := live, live, live, live, live
	another.ID = "grant-b"
	otherNode.ID, otherNode.TargetNodeID = "other-node", "elsewhere"
	foreign.ID, foreign.Project = "foreign", "another-project"
	expired.ID, expired.ExpiresAt = "expired", now
	unrelated.ID, unrelated.Action = "other-action", "connect"
	for _, g := range []protocol.Grant{live, another, otherNode, foreign, expired, unrelated} {
		if err := put(db, "grant", g.ID, g); err != nil {
			t.Fatal(err)
		}
	}
	getDesired := func() protocol.Desired {
		t.Helper()
		status, raw := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
		return decode[protocol.Desired](t, status, raw, 200)
	}
	before := getDesired()
	if len(before.RevokedGrants) != 0 {
		t.Fatal("unexpected initial revocations")
	}
	if db.postgres {
		// Fail the last write after node, grant and policy updates. None may
		// become visible until the whole revocation commits.
		if _, err := db.Exec("ALTER TABLE audit ADD CONSTRAINT reject_revoke CHECK (action <> 'egress.revoke')"); err != nil {
			t.Fatal(err)
		}
		code, _ := f.request(f.client, f.bob, "POST", "/v1/egress/revoke", "", map[string]string{"node_id": creator.ID})
		unchanged := getDesired()
		node, err := get[protocol.Node](db, "node", creator.ID)
		if code != 500 || err != nil || node.Revoked || unchanged.PolicyRevision != before.PolicyRevision || len(unchanged.RevokedGrants) != 0 {
			t.Fatalf("partial revocation after failed audit: status=%d err=%v", code, err)
		}
		if _, err := db.Exec("ALTER TABLE audit DROP CONSTRAINT reject_revoke"); err != nil {
			t.Fatal(err)
		}
	}
	status, raw := f.request(f.client, f.bob, "POST", "/v1/egress/revoke", "", map[string]string{"node_id": creator.ID})
	decode[map[string]bool](t, status, raw, 200)
	after := getDesired()
	node, err := get[protocol.Node](db, "node", creator.ID)
	if err != nil || !node.Revoked || after.PolicyRevision != before.PolicyRevision+1 ||
		!slices.Equal(after.RevokedGrants, []string{live.ID, another.ID}) {
		t.Fatalf("incorrect node revocation and grant projection: %v", after.RevokedGrants)
	}
	t.Logf("non-owner operator revoked node and published %v", after.RevokedGrants)
}
