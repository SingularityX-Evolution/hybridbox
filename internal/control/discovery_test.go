package control

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestPublicDiscovery(t *testing.T) {
	s := &Server{cfg: Config{Version: "v1.2.3", Issuer: "https://issuer.example.org", ClientID: "cli", Project: "private", OIDCConnectAddress: "private"}}
	for _, method := range []string{"GET", "POST", "OPTIONS", "HEAD", "DELETE"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(method, "/v1/discovery", nil))
		if method != "GET" {
			if w.Code != 405 || w.Header().Get("Allow") != "GET" {
				t.Fatal(method, w.Code)
			}
			continue
		}
		var got map[string]string
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 4 || got["oidc_issuer"] != s.cfg.Issuer || got["oidc_client_id"] != "cli" || got["api_version"] != "v1" || got["version"] != "v1.2.3" {
			t.Fatal("invalid discovery document")
		}
	}
}

func TestDiscoveryWithholdsPrivateIssuer(t *testing.T) {
	for _, raw := range []string{"http://localhost", "https://localhost", "https://127.0.0.1", "https://[::1]", "https://server.local", "https://issuer.example.org/?private=1"} {
		if publicIssuer(raw) != "" {
			t.Fatal("published private discovery value")
		}
	}
}

func TestDiscoveryExcludesSpecialNetworksAndDomains(t *testing.T) {
	for _, host := range []string{
		"100.64.0.1", "100.127.255.254", "198.18.0.1", "198.19.255.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
		"[64:ff9b::1]", "[64:ff9b:1::1]", "[2001:db8::42]", "[3fff::1]", "[::ffff:100.64.0.1]", "[2002::1]",
		"home.arpa", "auth.HOME.ARPA.", "auth.lan", "id.localdomain", "identity.invalid", "127.1", "0x7f.0.0.1",
	} {
		if publicIssuer("https://"+host+":443/oidc") != "" {
			t.Errorf("published %s", host)
		}
	}
	for _, host := range []string{"issuer.example.org", "notlan.org", "[2606:4700:4700::1111]", "100.128.0.1"} {
		raw := "https://" + host + "/oidc"
		if publicIssuer(raw) != raw {
			t.Errorf("rejected %s", host)
		}
	}
}
