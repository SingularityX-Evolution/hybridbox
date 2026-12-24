package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestExtraClientIDs(t *testing.T) {
	for _, value := range []string{"", "  ", "\tcli", "cli\n", "a\x00b", "a\u0085b"} {
		cfg := Config{ClientID: "web", ExtraClientIDs: []string{value}}
		if cfg.normalizeExtraClientIDs() == nil {
			t.Errorf("accepted invalid client ID %q", value)
		}
	}
	cfg := Config{ClientID: "web", ExtraClientIDs: []string{" web ", " cli ", "cli"}}
	if err := cfg.normalizeExtraClientIDs(); err != nil || len(cfg.ExtraClientIDs) != 1 || cfg.ExtraClientIDs[0] != "cli" {
		t.Fatal(cfg.ExtraClientIDs, err)
	}
}

func TestAudienceVerificationAndStoreUpgrade(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewUnstartedServer(nil)
	origin := "http://" + issuer.Listener.Addr().String()
	issuer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			write(w, 200, map[string]string{"issuer": origin, "jwks_uri": origin + "/keys"})
		case "/keys":
			write(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "test", Algorithm: "EdDSA", Use: "sig"}}})
		default:
			http.NotFound(w, r)
		}
	})
	issuer.Start()
	defer issuer.Close()
	cfg := Config{StateDir: t.TempDir(), Issuer: origin, ClientID: "web", Members: map[string]string{"user": "owner"}, Project: "project"}
	// Reopen the same persisted primary identity before and after enabling the CLI.
	for _, ids := range [][]string{nil, {" hybridbox-cli ", "web", "hybridbox-cli"}, nil} {
		cfg.ExtraClientIDs = ids
		srv, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		cliStatus := 401
		if len(ids) > 0 {
			cliStatus = 200
		}
		for _, tc := range []struct {
			name   string
			aud    any
			iss    string
			ttl    time.Duration
			status int
		}{
			{"primary", "web", origin, time.Hour, 200},
			{"cli", "hybridbox-cli", origin, time.Hour, cliStatus},
			{"multiple", []string{"other", "hybridbox-cli"}, origin, time.Hour, cliStatus},
			{"case", "WEB", origin, time.Hour, 401},
			{"unknown with allowed azp", "other", origin, time.Hour, 401},
			{"missing", nil, origin, time.Hour, 401},
			{"blank", "", origin, time.Hour, 401},
			{"empty", []string{}, origin, time.Hour, 401},
			{"wrong issuer", "web", origin + "/other", time.Hour, 401},
			{"expired", "web", origin, -time.Hour, 401},
			{"wrong signing key", "web", origin, time.Hour, 401},
		} {
			claims := map[string]any{"iss": tc.iss, "azp": "web", "exp": now.Add(tc.ttl).Unix(), "sub": "user"}
			if tc.aud != nil {
				claims["aud"] = tc.aud
			}
			raw, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			key := priv
			if tc.name == "wrong signing key" {
				_, key, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(raw)
			if err != nil {
				t.Fatal(err)
			}
			token, err := sig.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/v1/identity", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Errorf("extra=%v %s status=%d want %d", ids, tc.name, w.Code, tc.status)
			}
		}
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
