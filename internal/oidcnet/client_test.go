package oidcnet

import (
	"context"
	"net/http"
	"testing"
)

func TestPrivateRoutePreservesTLSVerification(t *testing.T) {
	c, err := NewClient("https://sso.example.test", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil || (tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify) {
		t.Fatal("TLS/proxy invariant broken")
	}
	if _, err = tr.DialContext(context.Background(), "tcp", "other.example.test:443"); err == nil {
		t.Fatal("foreign issuer dial allowed")
	}
	if err = c.CheckRedirect(&http.Request{}, nil); err == nil {
		t.Fatal("redirect allowed")
	}
}
func TestRejectUnsafeRoutes(t *testing.T) {
	for _, v := range [][2]string{{"http://sso.example", "192.0.2.1:443"}, {"https://u:p@sso.example", "192.0.2.1:443"}, {"https://sso.example", "host:443"}, {"https://sso.example", "192.0.2.1:80"}, {"https://sso.example:8443", "192.0.2.1:443"}} {
		if _, err := NewClient(v[0], v[1]); err == nil {
			t.Fatalf("accepted unsafe route %v", v)
		}
	}
}
