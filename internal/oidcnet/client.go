// Package oidcnet supports an explicit private route to a public OIDC issuer.
// The URL, TLS server name and normal certificate verification remain unchanged.
package oidcnet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

func NewClient(issuer, connectAddress string) (*http.Client, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("private OIDC route requires an HTTPS issuer")
	}
	host, port, err := net.SplitHostPort(connectAddress)
	if err != nil || net.ParseIP(host) == nil || port != "443" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("private OIDC route must be a numeric IP on port 443")
	}
	expected := net.JoinHostPort(u.Hostname(), "443")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != expected {
			return nil, errors.New("OIDC request left configured issuer")
		}
		return dialer.DialContext(ctx, network, connectAddress)
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("OIDC server redirect refused")
	}}, nil
}
