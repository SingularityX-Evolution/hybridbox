package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
	"github.com/tailscale/tailcat"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/feature"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func proxyRegion() *tailcfg.DERPRegion {
	return &tailcfg.DERPRegion{RegionID: 1, RegionCode: "local", Nodes: []*tailcfg.DERPNode{{
		Name: "relay", RegionID: 1, HostName: "relay.example.com", DERPPort: 9443,
		// No usable direct endpoint. Only CONNECT can reach this relay.
		IPv4: "none", IPv6: "none", STUNPort: -1,
	}}}
}

func disableExternalChecks(t *testing.T) {
	t.Helper()
	t.Setenv("IN_TS_TEST", "true")
	t.Cleanup(netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	}))
}

func TestTailcatProxyUpgradeAndStream(t *testing.T) {
	disableExternalChecks(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), func(string, ...any) {})
	defer relay.Close()
	upgrade := derpserver.Handler(relay)
	var upgrades atomic.Int32
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/derp/probe" || r.URL.Path == "/derp/latency-check" {
			upgrade.ServeHTTP(w, r)
			return
		}
		if r.Host != "relay.example.com:9443" || r.TLS.ServerName != "relay.example.com" || r.URL.Path != "/derp" ||
			!strings.EqualFold(r.Header.Get("Upgrade"), "derp") || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("incorrect DERP origin or upgrade headers")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upgrades.Add(1)
		upgrade.ServeHTTP(w, r)
	}))
	// Stop accepting CONNECT retries and join proxy handlers before closing their backend.
	t.Cleanup(edge.Close)
	hits := testutil.ConnectProxy(t, "relay.example.com:9443", edge.Listener.Addr().String())
	region := proxyRegion()
	region.Nodes[0].CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(edge.Certificate().Raw))
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	sb := testState()
	cfg := policyServer(sb).cfg
	cfg.GrantPublicKey = pub
	cfg.KeyPath = filepath.Join(t.TempDir(), "key.json")
	cfg.Region = region
	cfg.Dial = func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}
	cfg.Exec = func(context.Context, protocol.Sandbox, protocol.ExecRequest) (protocol.ExecResult, error) {
		return protocol.ExecResult{State: "completed", Stdout: []byte("ok")}, nil
	}
	server, err := NewServer(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Run(ctx)
	c := NewClient("")
	defer c.Close()
	c.SetAddress(server.Address())
	g := testGrant()
	g.SourcePeerKey, g.IssuedAt = c.PeerKey(), time.Now().UTC()
	signed, err := authz.Sign(private, g)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn, err := c.Connect(ctx, signed)
	if err != nil {
		t.Fatalf("connect after %s, CONNECT=%d Upgrade=%d: %v", time.Since(start), hits.Load(), upgrades.Load(), err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "echo" {
		t.Fatalf("echo: %q %v", reply, err)
	}
	g.ID, g.Action, g.ServiceID = "grant-exec", "exec", ""
	signed, err = authz.Sign(private, g)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Exec(ctx, signed, protocol.ExecRequest{Argv: []string{"true"}})
	if err != nil || string(result.Stdout) != "ok" || hits.Load() < 2 || upgrades.Load() < 2 {
		t.Fatalf("exec: %q %v; CONNECT=%d Upgrade=%d", result.Stdout, err, hits.Load(), upgrades.Load())
	}
	t.Logf("CONNECT=%d Upgrade=%d echo + exec in %s", hits.Load(), upgrades.Load(), time.Since(start))

	// A node listening on a direct loopback home must register a dynamic
	// route for a proxied destination before announcing the first peer.
	local, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	srcCfg := cfg
	srcCfg.Region = local.Region
	srcCfg.NodeID = "source"
	srcCfg.KeyPath = filepath.Join(t.TempDir(), "source.json")
	src, err := NewServer(ctx, srcCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	go src.Run(ctx)
	shared := src.Client(server.Address())
	defer shared.Close()
	before := upgrades.Load()
	g = testGrant()
	g.SourcePeerKey, g.IssuedAt = shared.PeerKey(), time.Now().UTC()
	g.LinkID, g.SourceNodeID, g.SourceSandboxID, g.SourceGeneration = "link-a", "source", "box", 1
	signed, err = authz.Sign(private, g)
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := shared.Connect(ctx, signed)
	if err != nil {
		t.Fatal(err)
	}
	defer dynamic.Close()
	if _, err = dynamic.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(dynamic, reply[:]); err != nil || string(reply[:]) != "echo" || upgrades.Load() <= before {
		t.Fatal("missing proxied shared stream")
	}
	shared.Close()
	src.tail.update.Lock()
	remaining := len(src.tail.regions)
	src.tail.update.Unlock()
	if remaining != 1 {
		t.Fatal("remote region retained after closing last handle")
	}
}

func TestTailcatProxyFailure(t *testing.T) {
	disableExternalChecks(t)
	for _, reject := range []bool{true, false} {
		t.Run(fmt.Sprintf("reject=%t", reject), func(t *testing.T) {
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, _, _ := w.(http.Hijacker).Hijack()
				defer conn.Close()
				io.WriteString(conn, "HTTP/1.1 407 proxyuser:proxysecret\r\n\r\n")
			}))
			defer proxy.Close()
			if !reject {
				proxy.Close()
			}
			testutil.ProxyEnv(t, strings.Replace(proxy.URL, "://", "://proxyuser:proxysecret@", 1))
			identity := tailcat.NewPrivateKey()
			ci := identity.Public
			ci.Region = []*tailcfg.DERPRegion{proxyRegion()}
			c := NewClient(string(ci.Addr()))
			defer c.Close()
			start := time.Now()
			_, err := c.Connect(t.Context(), protocol.SignedGrant{})
			if err == nil || !strings.Contains(err.Error(), "proxy") || reject && !strings.Contains(err.Error(), "407") ||
				strings.Contains(err.Error(), "proxyuser") || strings.Contains(err.Error(), "proxysecret") || time.Since(start) >= 3*time.Second {
				t.Fatalf("unexpected proxy failure after %s: %v", time.Since(start), err)
			}
			t.Logf("failed in %s: %v", time.Since(start), err)
		})
	}
}

// Force both payloads through DERP itself. A full Tailcat stream can switch
// to a direct UDP candidate after the initial relay handshake.
func TestDERPProxyPacketsAndNoProxy(t *testing.T) {
	relay := derpserver.New(key.NewNode(), func(string, ...any) {})
	defer relay.Close()
	edge := httptest.NewTLSServer(derpserver.Handler(relay))
	defer edge.Close()
	monitor := netmon.NewStatic()
	defer monitor.Close()
	region := proxyRegion()
	node := region.Nodes[0]
	node.DERPPort = edge.Listener.Addr().(*net.TCPAddr).Port
	node.IPv4 = "127.0.0.1"
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(edge.Certificate().Raw))
	authority := fmt.Sprintf("%s:%d", node.HostName, node.DERPPort)
	hits := testutil.ConnectProxy(t, authority, edge.Listener.Addr().String())
	for _, bypass := range []bool{false, true} {
		t.Run(fmt.Sprintf("bypass=%t", bypass), func(t *testing.T) {
			if bypass {
				node.HostName = "RELAY.Example.com."
				t.Setenv("no_proxy", authority)
			} else {
				t.Setenv("NO_PROXY", "relay.example.com:443")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p, err := prepareRelay(ctx, &tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{region}}, "", false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.close)
			before := hits.Load()
			connect := func() *derphttp.Client {
				t.Helper()
				c := derphttp.NewRegionClient(key.NewNode(), p.logf, monitor, func() *tailcfg.DERPRegion { return region })
				context.AfterFunc(ctx, func() { c.Close() })
				t.Cleanup(func() { c.Close() })
				if err := c.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				msg, err := c.Recv()
				if _, ok := msg.(derp.ServerInfoMessage); !ok || err != nil {
					t.Fatalf("DERP admission: %T %v", msg, err)
				}
				return c
			}
			a, b := connect(), connect()
			send := func(src, dst *derphttp.Client, data string) {
				t.Helper()
				if err := src.Send(dst.SelfPublicKey(), []byte(data)); err != nil {
					t.Fatal(err)
				}
				msg, err := dst.Recv()
				packet, ok := msg.(derp.ReceivedPacket)
				if !ok || err != nil || packet.Source != src.SelfPublicKey() || string(packet.Data) != data {
					t.Fatalf("DERP packet: %T %v", msg, err)
				}
			}
			send(a, b, "request")
			send(b, a, "reply")
			got := hits.Load() - before
			if bypass && got != 0 || !bypass && got != 2 {
				t.Fatalf("unexpected CONNECT count %d", got)
			}
			t.Logf("bidirectional DERP packets; CONNECT=%d", got)
		})
	}
}

func TestTailcatProxyMapRejectsWrongRelayCertificate(t *testing.T) {
	disableExternalChecks(t)
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upgraded despite incorrect relay certificate")
	}))
	// Stop accepting CONNECT retries and join proxy handlers before closing their backend.
	t.Cleanup(edge.Close)
	hits := testutil.ConnectProxy(t, "relay.example.com:9443", edge.Listener.Addr().String())
	region := proxyRegion()
	region.Nodes[0].CertName = "sha256-raw:" + strings.Repeat("0", 64)
	maps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: region}})
	}))
	defer maps.Close()
	ci := tailcat.NewPrivateKey().Public
	ci.RegionID = 1
	c := NewClient(string(ci.Addr()))
	defer c.Close()
	c.SetDERPMapURL(maps.URL)
	_, err := c.Connect(t.Context(), protocol.SignedGrant{})
	if err == nil || !strings.Contains(err.Error(), "TLS") || hits.Load() == 0 {
		t.Fatalf("CONNECT=%d, expected relay TLS failure: %v", hits.Load(), err)
	}
}

func checkRelayRoutes(t *testing.T, hosts ...string) {
	t.Helper()
	relayRoutes.Lock()
	defer relayRoutes.Unlock()
	if len(relayRoutes.hosts) != len(hosts) {
		t.Fatalf("expected routes for %v, got %d hosts", hosts, len(relayRoutes.hosts))
	}
	for _, host := range hosts {
		if route := relayRoutes.hosts[host]; route == nil || route.refs != 1 {
			t.Fatalf("expected exactly one route reference for %q", host)
		}
	}
}

func TestRelayEndpointValidation(t *testing.T) {
	testutil.ProxyEnv(t, "http://proxy.test")
	region := proxyRegion()
	ci := &tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{region}}
	node := &tailcfg.DERPNode{HostName: "127.0.0.1"}
	region.Nodes = append(region.Nodes, node)
	reject := func(want string) {
		t.Helper()
		p, err := prepareRelay(t.Context(), ci, "", false)
		if p != nil || err == nil || err.Error() != want {
			p.close()
			t.Fatalf("accepted invalid endpoint %q port %d or wrong error: %v", node.HostName, node.DERPPort, err)
		}
		checkRelayRoutes(t)
	}
	for _, port := range []int{-1, 65536} {
		node.DERPPort = port
		reject("invalid DERP port")
	}
	node.DERPPort = 0
	for _, host := range []string{
		"", ".", ".relay", "relay..test", "relay.test..", "relay test", "relay/test",
		"user@relay", "relay:443", "[::1]", "[relay]", "fe80::1%en0", "::1.",
		"-relay.test", "relay-.test", "bad_label", "K.test", strings.Repeat("a", 64),
	} {
		node.HostName = host
		reject("invalid DERP host")
	}
	for ch := 0; ch <= 31; ch++ {
		node.HostName = "relay" + string(rune(ch)) + ".test"
		reject("invalid DERP host")
	}
	node.HostName = "relay\x7f.test"
	reject("invalid DERP host")
	node.STUNOnly, node.DERPPort = true, -1
	region.Nodes[0].HostName = "::1"
	p, err := prepareRelay(t.Context(), ci, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	checkRelayRoutes(t, "::1")
	if p.attempt() != nil {
		t.Fatal("loopback address was proxied")
	}
}

func TestRelayCanonicalRoutes(t *testing.T) {
	testutil.ProxyEnv(t, "http://proxy.test")
	t.Setenv("NO_PROXY", "relay.example.com:443")
	region := proxyRegion()
	node := region.Nodes[0]
	node.HostName = "RELAY.Example.COM."
	ci := &tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{region}}
	p, err := prepareRelay(t.Context(), ci, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	checkRelayRoutes(t, "relay.example.com")
	hook := feature.HookProxyFromEnvironment.Get()
	for _, host := range []string{"relay.example.com", "Relay.Example.Com."} {
		u, err := hook(&http.Request{URL: &url.URL{Scheme: "https", Host: host}})
		if err != nil || u == nil || u.Host != "proxy.test" {
			t.Fatalf("missing proxy for host %q", host)
		}
	}
	node.HostName, node.DERPPort = "relay.example.com", 0
	conflict, err := prepareRelay(t.Context(), ci, "", false)
	if err == nil || !strings.Contains(err.Error(), "conflicting proxy routes") {
		conflict.close()
		t.Fatalf("default 443 bypass did not conflict with proxy: %v", err)
	}
	checkRelayRoutes(t, "relay.example.com")
	p.close()
	checkRelayRoutes(t)
	testutil.ProxyEnv(t, "http://user:p%ss@proxy.test")
	if p, err := prepareRelay(t.Context(), ci, "", false); err == nil || err.Error() != "invalid host proxy configuration" {
		p.close()
		t.Fatal("malformed proxy configuration did not fail closed for DERP")
	}
	checkRelayRoutes(t)
}

func TestRelayMapSelection(t *testing.T) {
	disableExternalChecks(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	testutil.ProxyEnv(t, proxy.URL)
	for _, id := range []tailcfg.DERPRegionID{1, -1} {
		t.Run(fmt.Sprintf("region=%d", id), func(t *testing.T) {
			other := proxyRegion()
			other.RegionID, other.RegionCode = 2, "other"
			n := other.Nodes[0]
			n.Name, n.RegionID, n.HostName = "other", 2, "other.example.com"
			n.InsecureForTests = id == 1
			dm := tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: proxyRegion(), 2: other}}
			maps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(dm)
			}))
			defer maps.Close()
			ci := &tailcat.ConnInfo{RegionID: id}
			p, err := prepareRelay(t.Context(), ci, maps.URL, false)
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()
			if len(ci.Region) != 1 || (id > 0 && ci.Region[0].RegionID != id) || !p.single {
				t.Fatal("expected one selected relay")
			}
			checkRelayRoutes(t, ci.Region[0].Nodes[0].HostName)
			p.close()
			checkRelayRoutes(t)
		})
	}
}

// Hold an active starter between route registration and lazy engine startup.
// A close in this window must keep the route until even a late successful
// dial has discarded its connection.
func TestRelayCloseDuringStartup(t *testing.T) {
	testutil.ProxyEnv(t, "http://proxy.test")
	ci := tailcat.NewPrivateKey().Public
	ci.Region = []*tailcfg.DERPRegion{proxyRegion()}
	c := NewClient(string(ci.Addr()))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	dialCtx, stop, err := c.relayContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	<-dialCtx.Done()
	if !errors.Is(context.Cause(dialCtx), net.ErrClosed) {
		stop()
		t.Fatalf("dial cancellation: %v", context.Cause(dialCtx))
	}
	checkRelayRoutes(t, "relay.example.com")
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	if err := c.finishDial(dialCtx, stop, a, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late dial: %v", err)
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection left open: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkRelayRoutes(t)
}

func TestRelayClosedBeforeFirstUse(t *testing.T) {
	testutil.ProxyEnv(t, "http://proxy.test")
	ci := tailcat.NewPrivateKey().Public
	ci.Region = []*tailcfg.DERPRegion{proxyRegion()}
	c := NewClient(string(ci.Addr()))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.open(t.Context(), protocol.ConnectHeader{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("open after close: %v", err)
	}
	if _, err := c.ObservePath(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("observe after close: %v", err)
	}
	checkRelayRoutes(t)
}

func TestRelayCloseDuringDial(t *testing.T) {
	disableExternalChecks(t)
	for _, op := range []string{"open", "observe", "fetch"} {
		t.Run(op, func(t *testing.T) {
			var direct atomic.Int32
			sentinel := httptest.NewUnstartedServer(http.NotFoundHandler())
			sentinel.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					direct.Add(1)
				}
			}
			sentinel.Start()
			defer sentinel.Close()
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			blocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (op == "fetch") != (r.Method == http.MethodGet) {
					t.Errorf("unexpected request %s for %s", r.Method, op)
				}
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer blocker.Close()
			defer close(release)
			testutil.ProxyEnv(t, blocker.URL)
			ci := tailcat.NewPrivateKey().Public
			if op == "fetch" {
				ci.RegionID = 1
			} else {
				region := proxyRegion()
				region.Nodes[0].IPv4 = "127.0.0.1"
				region.Nodes[0].DERPPort = sentinel.Listener.Addr().(*net.TCPAddr).Port
				ci.Region = []*tailcfg.DERPRegion{region}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			c := NewClient(string(ci.Addr()))
			c.SetDERPMapURL(blocker.URL)
			call := func() error {
				if op == "observe" {
					_, err := c.ObservePath(ctx)
					return err
				}
				conn, err := c.open(ctx, protocol.ConnectHeader{})
				if conn != nil {
					conn.Close()
				}
				return err
			}
			done := make(chan error, 2)
			go func() { done <- call() }()
			select {
			case <-entered:
			case err := <-done:
				c.Close()
				t.Fatalf("returned before blocking: %v", err)
			case <-ctx.Done():
				c.Close()
				t.Fatal("never reached blocking request")
			}
			if op != "fetch" {
				checkRelayRoutes(t, "relay.example.com")
			}
			go func() { done <- call() }()
			closed := make(chan error, 2)
			for range 2 {
				go func() { closed <- c.Close() }()
			}
			for range 100 {
				c.SetDERPMapURL(blocker.URL)
			}
			for range 2 {
				if err := <-done; !errors.Is(err, net.ErrClosed) {
					t.Errorf("cancelled %s: %v", op, err)
				}
				if err := <-closed; err != nil {
					t.Error(err)
				}
			}
			if err := call(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("%s after close: %v", op, err)
			}
			if direct.Load() != 0 || ctx.Err() != nil {
				t.Fatalf("direct dials=%d, context=%v", direct.Load(), ctx.Err())
			}
			checkRelayRoutes(t)
		})
	}
}

func TestSharedRelayEventsScopedToRegion(t *testing.T) {
	testutil.ProxyEnv(t, "http://proxy.test")
	defer checkRelayRoutes(t)
	home, away := proxyRegion(), proxyRegion()
	away.Nodes[0].HostName = "away.example.com"
	n := nodeTransport{self: transportNode(1, key.NewNode().Public(), key.NewDisco().Public(), 1), homeTargets: map[string]bool{"relay.example.com:9443": true}}
	var attempts []*relayAttempt
	for i, r := range []*tailcfg.DERPRegion{home, away} {
		ci := tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{r}}
		route, err := prepareRelay(t.Context(), &ci, "", i == 0)
		if err != nil {
			t.Fatal(err)
		}
		defer route.close()
		attempts = append(attempts, route.attempt())
		n.routes.Store(tailcfg.DERPRegionID(i+1), route)
	}
	n.relayLog("derphttp: CONNECT dial to %s: %v", "away.example.com:9443", "200 OK")
	select {
	case <-attempts[0].ready:
		t.Fatal("foreign CONNECT completed listener")
	default:
	}
	n.relayLog("derphttp: CONNECT dial to %s: %v", "relay.example.com:9443", "200 OK")
	if err := attempts[0].wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	n.relayLog("magicsock: derp-%d connected; connGen=%v", tailcfg.DERPRegionID(1), 1)
	select {
	case <-attempts[1].ready:
		t.Fatal("home completed remote")
	default:
	}
	n.relayLog("magicsock: derp-%d connected; connGen=%v", tailcfg.DERPRegionID(2), 1)
	if err := attempts[1].wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestMapTransientRetry(t *testing.T) {
	for _, status := range []int{403, 503, 504} {
		var calls atomic.Int32
		maps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(status)
				return
			}
			json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: proxyRegion()}})
		}))
		ci := &tailcat.ConnInfo{RegionID: 1}
		p, err := prepareRelay(t.Context(), ci, maps.URL, false)
		maps.Close()
		if p != nil {
			p.close()
		}
		if status == 403 {
			if err == nil || calls.Load() != 1 {
				t.Fatal("retried denial")
			}
		} else if err != nil || calls.Load() != 2 {
			t.Fatal("relay map retry failed", err)
		}
	}
}
