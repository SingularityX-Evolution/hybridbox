package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type reportedConn struct {
	net.Conn
	remote net.Addr
}

func (c *reportedConn) RemoteAddr() net.Addr { return c.remote }

type localTestDialer struct {
	mu            sync.Mutex
	backend       string
	calls         []string
	reportChecked bool
}

func (d *localTestDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.calls = append(d.calls, network+" "+address)
	d.mu.Unlock()
	conn, e := (&net.Dialer{}).DialContext(ctx, "tcp", d.backend)
	if e != nil {
		return nil, e
	}
	if !d.reportChecked {
		return conn, nil
	}
	a, e := net.ResolveTCPAddr(network, address)
	if e != nil {
		conn.Close()
		return nil, e
	}
	// This trusted test hook maps the checked public address to a local fixture;
	// production always uses net.Dialer and verifies its actual RemoteAddr.
	return &reportedConn{Conn: conn, remote: a}, nil
}
func (d *localTestDialer) count() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.calls) }
func startFixtureProxy(t *testing.T, backend string, extra func(*Config)) (*Server, *localTestDialer) {
	t.Helper()
	resolver := &testResolver{}
	resolver.set("example.com", "8.8.8.8")
	resolver.set("public.example.com", "8.8.8.8")
	dialer := &localTestDialer{backend: backend, reportChecked: true}
	config := Config{Resolver: resolver, Dialer: dialer, ConnectTimeout: time.Second, RequestTimeout: 5 * time.Second, TunnelLifetime: 5 * time.Second}
	if extra != nil {
		extra(&config)
	}
	server, e := Start(context.Background(), config)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, dialer
}
func proxyClient(t *testing.T, server *Server, tlsConfig *tls.Config) *http.Client {
	t.Helper()
	u, e := url.Parse("http://" + server.Addr())
	if e != nil {
		t.Fatal(e)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: tlsConfig, DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func TestHTTPForwardsCheckedIPAndStripsProxyHeadersWithoutFollowingRedirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	var mu sync.Mutex
	var audits []Event
	var seenHost, seenPath, seenAuthorization string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHost, seenPath, seenAuthorization = r.Host, r.URL.RequestURI(), r.Header.Get("Authorization")
		mu.Unlock()
		for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Guest-Hop", "Forwarded", "X-Forwarded-For"} {
			if r.Header.Get(name) != "" {
				t.Errorf("forwarded proxy credential/hop header %s", name)
			}
		}
		w.Header().Set("Connection", "close, X-Origin-Hop")
		w.Header().Set("X-Origin-Hop", "must-remove")
		w.Header().Set("Location", "http://169.254.169.254/latest/meta-data")
		w.WriteHeader(302)
	}))
	defer origin.Close()
	backend := strings.TrimPrefix(origin.URL, "http://")
	proxy, dialer := startFixtureProxy(t, backend, func(c *Config) { c.Audit = func(e Event) { mu.Lock(); audits = append(audits, e); mu.Unlock() } })
	client := proxyClient(t, proxy, nil)
	req, _ := http.NewRequest("GET", "http://public.example.com/resource?token=top-secret", nil)
	req.Header.Set("Authorization", "Bearer guest-intended-origin-token")
	req.Header.Set("Proxy-Authorization", "Basic proxy-secret")
	req.Header.Set("Connection", "X-Guest-Hop")
	req.Header.Set("X-Guest-Hop", "hidden")
	req.Header.Set("Forwarded", "for=trusted-host")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	response, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != 302 || response.Header.Get("X-Origin-Hop") != "" || dialer.count() != 1 {
		t.Fatalf("redirect/hop mismatch: status=%d hop=%q dials=%d", response.StatusCode, response.Header.Get("X-Origin-Hop"), dialer.count())
	}
	mu.Lock()
	if seenHost != "public.example.com:80" || seenPath != "/resource?token=top-secret" || seenAuthorization != "Bearer guest-intended-origin-token" {
		t.Fatalf("origin semantics changed: %s %s", seenHost, seenPath)
	}
	mu.Unlock()
	response, e = client.Get(response.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 403 || dialer.count() != 1 {
		t.Fatal("redirect target bypassed policy")
	}
	mu.Lock()
	raw, _ := json.Marshal(audits)
	mu.Unlock()
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "resource") || strings.Contains(string(raw), "Authorization") {
		t.Fatalf("audit leaked request details: %s", raw)
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if dialer.calls[0] != "tcp4 8.8.8.8:80" {
		t.Fatalf("dial re-resolved hostname: %v", dialer.calls)
	}
}
func TestHTTPSConnectPreservesOriginalTLSCertificate(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "original-tls") }))
	defer origin.Close()
	proxy, dialer := startFixtureProxy(t, strings.TrimPrefix(origin.URL, "https://"), nil)
	config := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client := proxyClient(t, proxy, config)
	response, e := client.Get("https://example.com/secret?token=hidden")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "original-tls" || response.TLS == nil || !response.TLS.PeerCertificates[0].Equal(origin.Certificate()) {
		t.Fatal("proxy did not preserve end-to-end origin TLS")
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.calls) != 1 || dialer.calls[0] != "tcp4 8.8.8.8:443" {
		t.Fatalf("CONNECT did not pin approved address: %v", dialer.calls)
	}
}
func TestDirectPrivateAndInvalidRequestsNeverDial(t *testing.T) {
	proxy, dialer := startFixtureProxy(t, "127.0.0.1:1", nil)
	tests := []string{
		"GET http://127.0.0.1/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"GET http://169.254.169.254/latest HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
		"GET http://user:password@public.example.com/ HTTP/1.1\r\nHost: public.example.com\r\n\r\n",
		"GET https://public.example.com/ HTTP/1.1\r\nHost: public.example.com\r\n\r\n",
		"GET http://public.example.com:443/ HTTP/1.1\r\nHost: public.example.com:443\r\n\r\n",
		"GET http://public.example.com/ HTTP/1.1\r\nHost: public.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"CONNECT public.example.com:80 HTTP/1.1\r\nHost: public.example.com:80\r\n\r\n",
		"CONNECT public.example.com:22 HTTP/1.1\r\nHost: public.example.com:22\r\n\r\n",
		"CONNECT [::ffff:127.0.0.1]:443 HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:443\r\n\r\n",
		"TRACE http://public.example.com/ HTTP/1.1\r\nHost: public.example.com\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: public.example.com\r\n\r\n",
	}
	for i, raw := range tests {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			conn, e := net.DialTimeout("tcp", proxy.Addr(), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(conn, raw)
			response, e := http.ReadResponse(bufio.NewReader(conn), nil)
			if e != nil {
				t.Fatal(e)
			}
			response.Body.Close()
			if response.StatusCode < 400 {
				t.Fatalf("invalid request accepted: %d", response.StatusCode)
			}
		})
	}
	if dialer.count() != 0 {
		t.Fatal("denied target was dialed")
	}
	req := httptest.NewRequest("GET", "http://public.example.com/", nil)
	req.Host = "another.example.com"
	record := httptest.NewRecorder()
	proxy.ServeHTTP(record, req)
	if record.Code != 403 {
		t.Fatal("mismatched structured Host accepted")
	}
}
func TestUnexpectedActualDialAddressFailsClosed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("request reached unapproved actual target") }))
	defer origin.Close()
	proxy, _ := startFixtureProxy(t, strings.TrimPrefix(origin.URL, "http://"), func(c *Config) { c.Dialer.(*localTestDialer).reportChecked = false })
	response, e := proxyClient(t, proxy, nil).Get("http://public.example.com/")
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("dialer actual address mismatch permitted")
	}
}
func echoFixture(t *testing.T) (net.Listener, <-chan struct{}) {
	t.Helper()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	closed := make(chan struct{})
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			close(closed)
			return
		}
		defer close(closed)
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return listener, closed
}
func tunnel(t *testing.T, proxy *Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, e := net.DialTimeout("tcp", proxy.Addr(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	// Pipelined TLS-like bytes exercise net/http's buffered hijack reader.
	_, e = io.WriteString(conn, "CONNECT public.example.com:443 HTTP/1.1\r\nHost: public.example.com:443\r\n\r\nhello")
	if e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(conn)
	response, e := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %d", response.StatusCode)
	}
	data := make([]byte, 5)
	if _, e = io.ReadFull(reader, data); e != nil || string(data) != "hello" {
		t.Fatalf("buffered tunnel bytes lost: %q %v", data, e)
	}
	return conn, reader
}
func TestCloseStopsAlreadyEstablishedTunnels(t *testing.T) {
	listener, remoteClosed := echoFixture(t)
	proxy, _ := startFixtureProxy(t, listener.Addr().String(), nil)
	conn, reader := tunnel(t, proxy)
	defer conn.Close()
	if e := proxy.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := reader.ReadByte(); e == nil {
		t.Fatal("established tunnel survived proxy close")
	}
	select {
	case <-remoteClosed:
	case <-time.After(time.Second):
		t.Fatal("upstream socket leaked")
	}
}
func TestTunnelLifetimeAndConnectionBound(t *testing.T) {
	listener, _ := echoFixture(t)
	proxy, dialer := startFixtureProxy(t, listener.Addr().String(), func(c *Config) { c.TunnelLifetime = 250 * time.Millisecond; c.MaxConnections = 1 })
	conn, reader := tunnel(t, proxy)
	defer conn.Close()
	second, e := net.DialTimeout("tcp", proxy.Addr(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	_, _ = io.WriteString(second, "CONNECT public.example.com:443 HTTP/1.1\r\nHost: public.example.com:443\r\n\r\n")
	_ = second.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	b := make([]byte, 1)
	if _, e = second.Read(b); e == nil {
		t.Fatal("second connection passed configured bound")
	}
	if dialer.count() != 1 {
		t.Fatal("connection bound did not cap upstream dials")
	}
	if _, e = reader.ReadByte(); e == nil {
		t.Fatal("tunnel exceeded maximum lifetime")
	}
}
func TestListenerValidation(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:0", "localhost:0", "[::1]:0", ":0"} {
		if server, e := Start(context.Background(), Config{Listen: listen}); e == nil {
			server.Close()
			t.Errorf("unsafe listener %q accepted", listen)
		}
	}
}
func TestCustomIPv6PrefixRejectsAdditionalTranslationRange(t *testing.T) {
	server := policyServer(t, &testResolver{}, nil)
	server.cfg.DenyPrefixes = []netip.Prefix{netip.MustParsePrefix("2001:4860:1234::/96")}
	if _, e := server.target(context.Background(), "2001:4860:1234::a00:1"); reasonFor(e) != "address_denied" {
		t.Fatal("configured translation prefix not denied")
	}
}
