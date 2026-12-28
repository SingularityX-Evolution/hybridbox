package hosthttp

import (
	"context"
	"errors"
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
		p, err := ProxyFunc()(u)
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
		check("https://relay.test:9443", false)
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
