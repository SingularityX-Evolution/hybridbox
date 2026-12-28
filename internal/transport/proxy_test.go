package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	defer edge.Close()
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
	defer edge.Close()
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
