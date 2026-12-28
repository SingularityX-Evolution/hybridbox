package hosthttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
)

func TestEnvironment(t *testing.T) {
	testutil.ProxyEnv(t, "")
	t.Setenv("HTTP_PROXY", "http://proxy.test")
	check := func(raw string, want bool) {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		original := *u
		p, err := ProxyFunc()(u)
		if *u != original {
			t.Fatal("proxy selection changed the origin URL")
		}
		if err != nil || (p != nil) != want {
			t.Fatalf("proxy for %s: want %t, got %t, err=%v", raw, want, p != nil, err)
		}
	}
	check("http://example.test", true)
	check("https://example.test", false)
	t.Setenv("https_proxy", "http://secure.test")
	for _, host := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "127.0.0.2", "[::1]", "[::ffff:127.0.0.1]"} {
		check("https://"+host+":9443", false)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		t.Setenv(name, ".example.test,relay.test:9443,192.0.2.0/24")
		check("https://api.example.test:8443", false)
		check("https://API.Example.Test.:8443", false)
		check("https://relay.test:9443", false)
		check("https://RELAY.test.:9443", false)
		check("https://relay.test.:443", true)
		check("https://relay.test:443", true)
		check("https://192.0.2.42", false)
		t.Setenv(name, "")
	}
}

func TestProxyConnectCancellationClosesTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	closed := make(chan struct{})
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		select {
		case <-r.Context().Done():
			close(closed)
		case <-time.After(4 * time.Second):
		}
	}))
	defer p.Close()
	testutil.ProxyEnv(t, p.URL)
	tr := ControlTransport(nil)
	defer tr.CloseIdleConnections()
	_, err := tr.DialContext(ctx, "tcp", "control.invalid:8443")
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "proxy CONNECT") {
		t.Fatalf("stalled proxy: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not observe tunnel shutdown")
	}
}

func TestMalformedProxyFailsClosed(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		t.Run(scheme, func(t *testing.T) {
			testutil.ProxyEnv(t, "")
			other := "http"
			if scheme == "http" {
				other = "https"
			}
			t.Setenv(other+"_proxy", "user:p%40ss@proxy.test:8080")
			for i, raw := range []string{
				"http://user:p%ss@proxy.test", "user:p@ss@proxy.test:80", "http://[::1:8080",
				"http://user:secret@proxy.test:bad", "proxy.test:65536", "proxy.test:0",
				"proxy.test:", "http://:8080", "http://[invalid]", "socks5://proxy.test",
			} {
				t.Setenv(scheme+"_proxy", raw)
				resolve := ProxyFunc()
				p, err := resolve(&url.URL{Scheme: scheme, Host: "control.invalid:8443"})
				if p != nil || err == nil || err.Error() != "invalid host proxy configuration" {
					t.Fatalf("case %d did not return a sanitized configuration error", i)
				}
				for _, host := range []string{"LOCALHOST.:8443", "127.0.0.1:8443", "[::1]:8443"} {
					if p, err := resolve(&url.URL{Scheme: scheme, Host: host}); p != nil || err != nil {
						t.Fatalf("case %d broke loopback bypass", i)
					}
				}
				p, err = resolve(&url.URL{Scheme: other, Host: "example.test"})
				if err != nil || p == nil || p.Host != "proxy.test:8080" || p.Scheme != "http" {
					t.Fatalf("case %d broke the other scheme's proxy", i)
				}
			}
		})
	}
	testutil.ProxyEnv(t, "http://user:bad%pass@proxy.test")
	t.Setenv("NO_PROXY", "*")
	tr := ControlTransport(nil)
	defer tr.CloseIdleConnections()
	if _, err := tr.DialContext(t.Context(), "tcp", "control.invalid:8443"); err == nil || err.Error() != "invalid host proxy configuration" {
		t.Fatal("control dial did not reject a malformed HTTPS proxy before dialing")
	}
}

func TestProxyConnectTrailingData(t *testing.T) {
	closed := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		// A single write simulates a banner coalesced with the response.
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nunexpected banner")
		if _, err := conn.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			close(closed)
		}
	}))
	defer proxy.Close()
	testutil.ProxyEnv(t, proxy.URL)
	tr := ControlTransport(nil)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "control.invalid:8443")
	if conn != nil {
		conn.Close()
	}
	if err == nil || err.Error() != "proxy CONNECT: unexpected trailing data" {
		t.Fatalf("expected immediate CONNECT rejection, got %v", err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("proxy tunnel left open")
	}
}
