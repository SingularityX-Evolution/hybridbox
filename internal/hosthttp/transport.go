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
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// ProxyFunc snapshots the process environment, including NO_PROXY, for one
// client. HTTPS uses HTTPS_PROXY even when the proxy itself speaks plain HTTP.
func ProxyFunc() func(*url.URL) (*url.URL, error) {
	resolve := httpproxy.FromEnvironment().ProxyFunc()
	return func(target *url.URL) (*url.URL, error) {
		host := strings.TrimSuffix(target.Hostname(), ".")
		if strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback() {
			return nil, nil
		}
		p, err := resolve(target)
		if err != nil {
			return nil, errors.New("invalid host proxy configuration")
		}
		if p != nil && (p.Hostname() == "" || (p.Scheme != "http" && p.Scheme != "https")) {
			return nil, errors.New("host proxy must be an HTTP or HTTPS endpoint")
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

func connect(ctx context.Context, d *net.Dialer, p *url.URL, target string) (net.Conn, error) {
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
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tunnel, 64<<10)), req)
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
	return tunnel, nil
}
