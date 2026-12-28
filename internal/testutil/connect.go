package testutil

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ProxyEnv isolates tests from the runner's proxy settings.
func ProxyEnv(t *testing.T, endpoint string) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "")
	}
	t.Setenv("HTTPS_PROXY", endpoint)
}

// ConnectProxy allows exactly one authority and forwards to a test listener
// without DNS. Count only authenticated CONNECTs, never ordinary HTTP traffic.
func ConnectProxy(t *testing.T, authority, backend string) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != authority || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("proxyuser:proxysecret")) {
			t.Errorf("unexpected proxy request for %s or incorrect credential isolation", r.Host)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		upstream, err := net.DialTimeout("tcp", backend, time.Second)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		hits.Add(1)
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{})
		go func() {
			io.Copy(upstream, rw.Reader)
			upstream.Close()
			close(done)
		}()
		io.Copy(conn, upstream)
		conn.Close()
		<-done
	}))
	t.Cleanup(proxy.Close)
	ProxyEnv(t, strings.Replace(proxy.URL, "://", "://proxyuser:proxysecret@", 1))
	return &hits
}
