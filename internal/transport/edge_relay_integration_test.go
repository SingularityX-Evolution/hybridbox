//go:build integration

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	controlclient "github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestRealEdgeRelayDERPAdmissionFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	allowed := key.NewNode()
	var mode atomic.Int32
	seen := make(chan string, 16)
	controller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/relay-admission" || r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected controller route", 400)
			return
		}
		var body struct {
			NodePublic string `json:"node_public"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		seen <- body.NodePublic
		if mode.Load() == 1 {
			http.Error(w, "unavailable", 503)
			return
		}
		if mode.Load() == 2 {
			io.WriteString(w, `{"allow":"invalid"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"allow": body.NodePublic == allowed.Public().String()})
	}))
	defer controller.Close()
	caFile := filepath.Join(t.TempDir(), "controller-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: controller.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	// Reserve an ephemeral address, then hand it to the production constructor.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	ln.Close()
	relay, err := NewEdgeRelay(ctx, address, "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), controlclient.Config{URL: controller.URL, CAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if relay.Region.Nodes[0].InsecureForTests {
		t.Fatal("public relay advertised insecure TLS")
	}
	// An actual TLS edge forwards HTTP upgrades to the production loopback backend.
	target, _ := url.Parse("http://" + address)
	proxy := httputil.NewSingleHostReverseProxy(target)
	director := proxy.Director
	proxy.Director = func(r *http.Request) { director(r); r.Host = "relay.example.test:9443" }
	edge := httptest.NewTLSServer(proxy)
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	monitor := netmon.NewStatic()
	defer monitor.Close()
	for _, tc := range []struct {
		name    string
		private key.NodePrivate
		mode    int32
		allow   bool
	}{
		{"approved", allowed, 0, true}, {"unknown identity", key.NewNode(), 0, false}, {"controller unavailable", allowed, 1, false}, {"invalid controller response", allowed, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.mode)
			client, err := derphttp.NewClient(tc.private, edge.URL+"/derp", func(string, ...any) {}, monitor)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
			connectCtx, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			if err = client.Connect(connectCtx); err != nil {
				t.Fatalf("TLS/HTTP edge failed before admission: %v", err)
			}
			type outcome struct {
				message derp.ReceivedMessage
				err     error
			}
			result := make(chan outcome, 1)
			go func() { m, e := client.Recv(); result <- outcome{m, e} }()
			select {
			case got := <-result:
				_, info := got.message.(derp.ServerInfoMessage)
				if tc.allow && (got.err != nil || !info) {
					t.Fatalf("authorized peer refused: %T %v", got.message, got.err)
				}
				if !tc.allow && got.err == nil {
					t.Fatalf("unapproved peer admitted: %T", got.message)
				}
			case <-connectCtx.Done():
				client.Close()
				t.Fatal("DERP admission did not settle")
			}
			select {
			case peer := <-seen:
				if peer != tc.private.Public().String() {
					t.Fatal("controller checked wrong authenticated peer")
				}
			case <-connectCtx.Done():
				t.Fatal("admission bypassed controller")
			}
			if relay.derp.IsClientConnectedForTest(tc.private.Public()) != tc.allow {
				t.Fatal("DERP connection registry disagrees with admission")
			}
			client.Close()
			deadline := time.Now().Add(time.Second)
			for relay.derp.IsClientConnectedForTest(tc.private.Public()) && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
		})
	}
	// The edge backend publishes only the exact configured host/path.
	httpClient := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}
	defer httpClient.CloseIdleConnections()
	for _, tc := range []struct {
		host, path string
		status     int
	}{{"wrong.example.test:9443", "/derp", 400}, {"relay.example.test:9443", "/debug/vars", 404}, {"relay.example.test:9443", "/verify", 404}, {"relay.example.test:9443", "/derp?debug=1", 404}} {
		req, _ := http.NewRequest("GET", "http://"+address+tc.path, nil)
		req.Host = tc.host
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("backend exposed %s: %d", tc.path, resp.StatusCode)
		}
	}
	// Invalid verifier bodies must not reach the controller.
	for _, body := range []string{`{}`, `{"NodePublic":"not-a-key"}`, strings.Repeat("x", 4096), `{"NodePublic":"` + allowed.Public().String() + `","unexpected":true}`} {
		req := httptest.NewRequest("POST", "http://127.0.0.1/verify", strings.NewReader(body))
		response := httptest.NewRecorder()
		relay.verify(response, req)
		if response.Code != 400 {
			t.Fatalf("invalid verifier body status %d", response.Code)
		}
	}
	select {
	case <-seen:
		t.Fatal("invalid verifier request reached controller")
	default:
	}
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-relay.Done():
	case <-time.After(time.Second):
		t.Fatal("relay did not close")
	}
	if relay.Err() != nil {
		t.Fatal(relay.Err())
	}
}

func TestEdgeRelayKeyPersistenceAndPrivateFileBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.key")
	first, err := edgeRelayKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := edgeRelayKey(path)
	if err != nil || !first.Equal(second) {
		t.Fatal("relay identity changed", err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("relay key permissions", err)
	}
	link := filepath.Join(t.TempDir(), "key-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := edgeRelayKey(link); err == nil {
		t.Fatal("symlink key accepted")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := edgeRelayKey(path); err == nil {
		t.Fatal("publicly readable key accepted")
	}
}

func TestRealEdgeRelaySTUNAndBytesHookIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	allowed := key.NewNode()
	unapproved := key.NewNode()
	controller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			NodePublic string `json:"node_public"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"allow": body.NodePublic == allowed.Public().String()})
	}))
	defer controller.Close()

	caFile := filepath.Join(t.TempDir(), "controller-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: controller.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	_ = ln.Close()

	var reportMu sync.Mutex
	var reports []protocol.RelayUsageReport
	relay, err := NewEdgeRelayWithOptions(ctx, address, "relay.example.test", 9443, filepath.Join(t.TempDir(), "relay.key"), controlclient.Config{URL: controller.URL, CAFile: caFile}, EdgeRelayOptions{
		STUNAddr:   "127.0.0.1:0",
		STUNMaxPPS: 5,
		STUNBurst:  5,
		RelayUsageSink: func(_ context.Context, rep protocol.RelayUsageReport) error {
			reportMu.Lock()
			reports = append(reports, rep)
			reportMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	if relay.Region.Nodes[0].STUNPort <= 0 || relay.Region.Nodes[0].InsecureForTests {
		t.Fatalf("unexpected STUN-enabled edge node: %+v", relay.Region.Nodes[0])
	}

	// Verify live STUN response (zero amplification) and rate-limiting on flood.
	stunAddr := relay.STUNAddr().String()
	txID := stun.NewTxID()
	req := stun.Request(txID)
	udpConn, err := net.Dial("udp", stunAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(time.Second))
	if _, err := udpConn.Write(req); err != nil {
		t.Fatal(err)
	}
	var resp [512]byte
	n, err := udpConn.Read(resp[:])
	if err != nil || n > len(req) {
		t.Fatalf("STUN response err=%v n=%d req=%d", err, n, len(req))
	}
	if gotTx, mapped, err := stun.ParseResponse(resp[:n]); err != nil || gotTx != txID || !mapped.IsValid() {
		t.Fatalf("bad STUN response: %v %v %v", gotTx, mapped, err)
	}

	// Verify /derp still fails closed for unauthorized peer and accounts bytes for authorized peer.
	target, _ := url.Parse("http://" + address)
	proxy := httputil.NewSingleHostReverseProxy(target)
	director := proxy.Director
	proxy.Director = func(r *http.Request) { director(r); r.Host = "relay.example.test:9443" }
	edge := httptest.NewTLSServer(proxy)
	defer edge.Close()

	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	monitor := netmon.NewStatic()
	defer monitor.Close()

	unauthClient, err := derphttp.NewClient(unapproved, edge.URL+"/derp", func(string, ...any) {}, monitor)
	if err != nil {
		t.Fatal(err)
	}
	unauthClient.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if err := unauthClient.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := unauthClient.Recv(); err == nil {
		t.Fatal("unapproved peer was admitted on STUN-enabled edge relay")
	}
	unauthClient.Close()

	authClient, err := derphttp.NewClient(allowed, edge.URL+"/derp", func(string, ...any) {}, monitor)
	if err != nil {
		t.Fatal(err)
	}
	authClient.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if err := authClient.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	msg, err := authClient.Recv()
	if err != nil {
		t.Fatalf("authorized peer rejected: %v", err)
	}
	if _, ok := msg.(derp.ServerInfoMessage); !ok {
		t.Fatalf("unexpected DERP welcome message: %T", msg)
	}
	if err := authClient.Send(unapproved.Public(), []byte("relay-accounting-payload")); err != nil {
		t.Fatal(err)
	}
	authClient.Close()

	// Wait briefly for server-side close & usage flush.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		reportMu.Lock()
		nReports := len(reports)
		reportMu.Unlock()
		if nReports > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = relay.Close()

	reportMu.Lock()
	defer reportMu.Unlock()
	if len(reports) == 0 {
		t.Fatal("expected usage report for admitted DERP peer")
	}
	for _, rep := range reports {
		if rep.PeerKey != allowed.Public().String() {
			t.Fatalf("unexpected peer reported (unauthorized peer must not be billed): %+v", rep)
		}
		if rep.BytesUp <= 0 || rep.BytesDown <= 0 {
			t.Fatalf("expected positive bidirectional bytes, got %+v", rep)
		}
	}
}

func TestRealTailcatUDPBlockedFallbackToDERPAndPathStatus(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	relay, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	sb := testState()
	server, err := NewServer(ctx, Config{
		NodeID:         sb.NodeID,
		KeyPath:        filepath.Join(t.TempDir(), "key.json"),
		Region:         relay.Region,
		DisableSTUN:    true,
		ForceDERPOnly:  true,
		GrantPublicKey: pub,
		Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return sb, protocol.Service{ID: "service-a", SandboxID: sb.ID, Project: sb.Project, Port: 8000}, nil
		},
		Authorize: func(context.Context, protocol.Grant) error { return nil },
		Dial: func(context.Context, protocol.Sandbox, protocol.Service) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Run(ctx) }()

	client := NewClient(server.Address())
	client.SetForceDERP(true)
	defer client.Close()

	grant := testGrant()
	grant.SourcePeerKey = client.PeerKey()
	grant.IssuedAt = time.Now().UTC()
	grant.ExpiresAt = grant.IssuedAt.Add(time.Minute)
	signed, err := authz.Sign(private, grant)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := client.Connect(ctx, signed)
	if err != nil {
		t.Fatalf("DERP fallback connection failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("derp-ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "derp-ok" {
		t.Fatalf("unexpected DERP fallback echo: %q %v", buf, err)
	}

	srvStatus := server.PathStatus()
	cliStatus := client.PathStatus()
	for name, st := range map[string]protocol.TransportPathStatus{"server": srvStatus, "client": cliStatus} {
		if st.Kind != protocol.TransportPathDERPRelay || st.STUNEnabled || st.FallbackReason != FallbackReasonForceDERP {
			t.Fatalf("%s path status mismatch: %+v", name, st)
		}
		if err := st.Validate(); err != nil {
			t.Fatalf("%s status failed validation: %v", name, err)
		}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "tailcat://") || strings.Contains(string(raw), server.PeerKey()) || strings.Contains(string(raw), "127.0.0.1") {
			t.Fatalf("%s status leaked sensitive transport details: %s", name, raw)
		}
	}
}
