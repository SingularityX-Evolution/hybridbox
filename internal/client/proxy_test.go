package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
)

func deviceIdentity(t *testing.T, cfg *Config) *x509.CertPool {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg.CertFile, cfg.KeyFile = filepath.Join(dir, "device.pem"), filepath.Join(dir, "key.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := WritePrivateFile(cfg.CertFile, cert); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFile(cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	return roots
}

func TestProxyControlMTLSReuse(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", h2), func(t *testing.T) {
			var handshakes atomic.Int32
			start, release := make(chan struct{}), make(chan struct{})
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName != "control.example.com" || len(r.TLS.VerifiedChains) == 0 ||
					r.Header.Get("Proxy-Authorization") != "" || (r.ProtoMajor == 2) != h2 {
					t.Error("unexpected origin identity, proxy headers or HTTP version")
				}
				switch r.URL.Path {
				case "/v1/nodes/self/events":
					close(start)
					select {
					case <-release:
					case <-r.Context().Done():
					}
				case "/v1/error":
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"code":"forbidden"}`)
					return
				}
				io.WriteString(w, `{"ok":true}`)
			}))
			cfg := Config{URL: "https://control.example.com:8443"}
			s.EnableHTTP2 = h2
			s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: deviceIdentity(t, &cfg),
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
					handshakes.Add(1)
					return nil, nil
				},
			}
			s.StartTLS()
			defer s.Close()
			hits := testutil.ConnectProxy(t, "control.example.com:8443", s.Listener.Addr().String())
			cfg.CAFile = caFile(t, s)
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for i := range 6 {
				if i == 2 {
					var api *Error
					if err := c.Do(ctx, "GET", "/v1/error", nil, nil, ""); !errors.As(err, &api) || api.Status != http.StatusForbidden {
						t.Fatal(err)
					}
				} else if err := c.Do(ctx, "POST", "/v1/reports", struct{}{}, nil, ""); err != nil {
					t.Fatal(err)
				}
			}
			if handshakes.Load() != 1 || hits.Load() != 1 {
				t.Fatalf("six requests used CONNECT=%d handshakes=%d", hits.Load(), handshakes.Load())
			}
			done := make(chan error, 1)
			go func() { done <- c.Do(ctx, "GET", "/v1/nodes/self/events", nil, nil, "") }()
			select {
			case <-start:
			case err := <-done:
				t.Fatalf("events request ended early: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			err = c.Do(ctx, "GET", "/healthz", nil, nil, "")
			if h2 && err == nil {
				if handshakes.Load() != 1 || hits.Load() != 1 {
					t.Error("HTTP/2 did not multiplex the short request with the long poll")
				}
				t.Log("one HTTP/2 handshake including concurrent long poll")
				c.Close()
				err = c.Do(ctx, "GET", "/healthz", nil, nil, "")
			}
			close(release)
			if pollErr := <-done; err != nil || pollErr != nil {
				t.Fatalf("short request: %v, long poll: %v", err, pollErr)
			}
			// HTTP/1.1 needs a second connection for the concurrent call.
			// HTTP/2 should need one only after explicit pool retirement.
			if handshakes.Load() != 2 || hits.Load() != 2 {
				t.Fatalf("CONNECT=%d handshakes=%d want 2", hits.Load(), handshakes.Load())
			}
			t.Logf("six requests: one handshake; final CONNECT=%d handshakes=%d", hits.Load(), handshakes.Load())
			cfg.URL = "https://wrong.invalid:8443"
			testutil.ConnectProxy(t, "wrong.invalid:8443", s.Listener.Addr().String())
			wrong, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer wrong.Close()
			var nameErr x509.HostnameError
			if err := wrong.Do(ctx, "GET", "/healthz", nil, nil, ""); !errors.As(err, &nameErr) {
				t.Fatalf("expected certificate name rejection, got %v", err)
			}
		})
	}
}

func TestControlProxyFailureAndLoopback(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		conn, _, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 407 proxyuser:proxysecret\r\n\r\n")
	}))
	defer proxy.Close()
	testutil.ProxyEnv(t, "")
	t.Setenv("https_proxy", strings.Replace(proxy.URL, "://", "://proxyuser:proxysecret@", 1))
	t.Setenv("HTTP_PROXY", proxy.URL)
	local := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer local.Close()
	check := func(origin string) error {
		t.Helper()
		c, err := New(Config{URL: origin, CAFile: caFile(t, local)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.Do(t.Context(), "GET", "/healthz", nil, nil, "")
	}
	if err := check(local.URL); err != nil || hits.Load() != 0 {
		t.Fatalf("loopback: %v, proxy hits: %d", err, hits.Load())
	}
	for _, refused := range []bool{false, true} {
		if refused {
			proxy.Close()
		}
		start := time.Now()
		err := check("https://control.invalid:8443")
		if err == nil || !strings.Contains(err.Error(), "proxy") || !refused && !strings.Contains(err.Error(), "407") ||
			strings.Contains(err.Error(), "proxyuser") || strings.Contains(err.Error(), "proxysecret") || time.Since(start) >= 3*time.Second {
			t.Fatalf("unexpected proxy failure after %s: %v", time.Since(start), err)
		}
		t.Logf("failed in %s: %v", time.Since(start), err)
	}
}

func TestHTTPSProxyDoesNotUseControlTrust(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted proxy received a CONNECT")
	}))
	defer proxy.Close()
	testutil.ProxyEnv(t, proxy.URL)
	// Deliberately pin this self-signed cert as the *target's* CA only.
	cfg := Config{URL: "https://control.example.com", CAFile: caFile(t, proxy)}
	deviceIdentity(t, &cfg)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var unknown x509.UnknownAuthorityError
	if err := c.Do(t.Context(), "GET", "/healthz", nil, nil, ""); !errors.As(err, &unknown) || !strings.Contains(err.Error(), "proxy TLS") {
		t.Fatalf("expected independent proxy certificate failure: %v", err)
	}
}

// Lose all upstream frames on one tunnel, including PING acknowledgements,
// while leaving the TCP connection and outbound writes apparently healthy.
type silentTunnel struct {
	net.Conn
	drop *atomic.Bool
}

func (c *silentTunnel) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		if !c.drop.Load() || err != nil {
			return n, err
		}
	}
}

func TestHTTP2BlackholeEviction(t *testing.T) {
	var drop atomic.Bool
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("missing HTTP/2")
		}
		if r.Method == "POST" {
			drop.Store(true)
		}
		w.WriteHeader(200)
	}))
	s.EnableHTTP2 = true
	cfg := Config{URL: "https://control.example.com"}
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: deviceIdentity(t, &cfg)}
	s.StartTLS()
	defer s.Close()
	hits := testutil.ConnectProxy(t, "control.example.com:443", s.Listener.Addr().String())
	cfg.CAFile = caFile(t, s)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tr := c.http.Transport.(*deviceTransport).current.Load()
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout != 10*time.Second || tr.HTTP2.PingTimeout != 5*time.Second {
		t.Fatal("missing ping policy")
	}
	tr.HTTP2.SendPingTimeout = 200 * time.Millisecond
	tr.HTTP2.PingTimeout = 100 * time.Millisecond
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil || drop.Load() {
			return conn, err
		}
		return &silentTunnel{conn, &drop}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err = c.Do(ctx, "POST", "/v1/nodes/self/reports", struct{}{}, nil, ""); err == nil || ctx.Err() != nil || !drop.Load() {
		t.Fatal("dead connection not evicted by ping", err)
	}
	if err = c.Do(ctx, "GET", "/v1/nodes/self/commands", nil, nil, ""); err != nil || hits.Load() != 2 {
		t.Fatal("poll did not use fresh tunnel", err, hits.Load())
	}
}
