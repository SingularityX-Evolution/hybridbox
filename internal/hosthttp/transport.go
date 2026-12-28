// Package hosthttp configures the host's control and relay connections.
package hosthttp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"golang.org/x/net/http/httpproxy"
)

// CanonicalHost is the common key for NO_PROXY and the host-only DERP hook.
func CanonicalHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// httpproxy silently ignores malformed entries. Check each configured
// authority separately so a parse error cannot turn into a direct dial.
func validProxy(raw string) bool {
	if raw == "" {
		return true
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		strings.Count(raw, "@") > 1 || strings.ContainsAny(raw, "?#") ||
		(u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.Is6() {
			return false
		}
	} else if strings.ContainsAny(u.Hostname(), "[]:") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n != 0
	}
	return true
}

// ProxyFunc snapshots the process environment, including NO_PROXY, for one
// client. HTTPS uses HTTPS_PROXY even when the proxy itself speaks plain HTTP.
func ProxyFunc() func(*url.URL) (*url.URL, error) {
	envCfg := httpproxy.FromEnvironment()
	httpOK, httpsOK := validProxy(envCfg.HTTPProxy), validProxy(envCfg.HTTPSProxy)
	resolve := envCfg.ProxyFunc()
	return func(target *url.URL) (*url.URL, error) {
		host := CanonicalHost(target.Hostname())
		if host == "localhost" || net.ParseIP(host).IsLoopback() {
			return nil, nil
		}
		if (target.Scheme == "https" && !httpsOK) || (target.Scheme == "http" && !httpOK) {
			return nil, errors.New("invalid host proxy configuration")
		}
		u := *target
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			u.Host = "[" + host + "]"
		} else {
			u.Host = host
		}
		p, err := resolve(&u)
		if err != nil {
			return nil, errors.New("invalid host proxy configuration")
		}
		return p, nil
	}
}

// ControlTransport is for HTTPS origins only. DialContext establishes just
// the tunnel. net/http still handles the origin's TLS, ALPN and connection
// pool. Using the same TLSClientConfig for an HTTPS proxy would expose device
// identity to the proxy and apply the pinned control CA to the wrong peer.
func ControlTransport(tc *tls.Config) *http.Transport {
	proxy := ProxyFunc()
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		TLSClientConfig:       tc,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			p, err := proxy(&url.URL{Scheme: "https", Host: addr})
			if err != nil {
				return nil, err
			}
			if p == nil {
				return d.DialContext(ctx, network, addr)
			}
			return connect(ctx, d, p, addr)
		},
	}
}

func ProxyAuthorization(p *url.URL) string {
	if p.User == nil {
		return ""
	}
	password, _ := p.User.Password()
	r := &http.Request{Header: make(http.Header)}
	r.SetBasicAuth(p.User.Username(), password)
	return r.Header.Get("Authorization")
}

func connect(ctx context.Context, d *net.Dialer, p *url.URL, target string) (_ net.Conn, failure error) {
	start := time.Now()
	diag.Mark(ctx, "proxy_start")
	defer func() { diag.Record(ctx, "proxy_done", start, failure, 0) }()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	port := p.Port()
	if port == "" {
		port = "80"
		if p.Scheme == "https" {
			port = "443"
		}
	}
	addr := net.JoinHostPort(p.Hostname(), port)
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("proxy dial: %w", err)
	}
	// Bound both writes and reads, even for a proxy that accepts TCP and
	// never replies. Stop the callback before handing off the live tunnel.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var tunnel net.Conn = conn
	if p.Scheme == "https" {
		diag.Mark(ctx, "proxy_tls")
		outer := tls.Client(conn, &tls.Config{ServerName: p.Hostname(), MinVersion: tls.VersionTLS12})
		if err := outer.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy TLS handshake: %w", err)
		}
		tunnel = outer
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if auth := ProxyAuthorization(p); auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.Write(tunnel); err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT write: %w", err)
	}
	// A TLS origin sends no data until our ClientHello. Never read an
	// unbounded body or surface arbitrary proxy reason text in diagnostics.
	br := bufio.NewReader(io.LimitReader(tunnel, 64<<10))
	resp, err := http.ReadResponse(br, req)
	if err != nil || !stop() {
		conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("proxy CONNECT: %w", ctx.Err())
		}
		return nil, errors.New("proxy CONNECT: invalid or incomplete response")
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected (HTTP %d)", resp.StatusCode)
	}
	if br.Buffered() != 0 {
		conn.Close()
		return nil, errors.New("proxy CONNECT: unexpected trailing data")
	}
	return tunnel, nil
}
