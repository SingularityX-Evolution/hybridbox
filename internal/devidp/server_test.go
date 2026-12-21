package devidp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

func issuer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	h := httptest.NewUnstartedServer(nil)
	s, e := New("http://"+h.Listener.Addr().String(), "sbx")
	if e != nil {
		t.Fatal(e)
	}
	h.Config.Handler = s.Handler()
	h.Start()
	t.Cleanup(h.Close)
	return s, h
}
func authCode(t *testing.T, h *httptest.Server, subject, verifier string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"sbx"}, "redirect_uri": {"http://127.0.0.1:12345/callback"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"test-state"}, "nonce": {"test-nonce"}, "subject": {subject}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := c.Get(h.URL + "/authorize?" + q.Encode())
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	if r.StatusCode != 302 {
		t.Fatalf("authorize %d", r.StatusCode)
	}
	u, e := url.Parse(r.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	if u.Query().Get("state") != "test-state" {
		t.Fatal("state lost")
	}
	return u.Query().Get("code")
}
func exchange(t *testing.T, h *httptest.Server, code, verifier string) (int, string) {
	t.Helper()
	r, e := http.PostForm(h.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"sbx"}, "redirect_uri": {"http://127.0.0.1:12345/callback"}, "code": {code}, "code_verifier": {verifier}})
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	var v map[string]any
	if e = json.NewDecoder(r.Body).Decode(&v); e != nil {
		t.Fatal(e)
	}
	token, _ := v["id_token"].(string)
	return r.StatusCode, token
}
func TestRealPKCEAndTokenVerification(t *testing.T) {
	_, h := issuer(t)
	p, e := oidc.NewProvider(context.Background(), h.URL)
	if e != nil {
		t.Fatal(e)
	}
	v := p.Verifier(&oidc.Config{ClientID: "sbx"})
	verifier := strings.Repeat("v", 43)
	for _, sub := range []string{"alice", "bob"} {
		code := authCode(t, h, sub, verifier)
		status, raw := exchange(t, h, code, verifier)
		if status != 200 {
			t.Fatalf("exchange %d", status)
		}
		id, e := v.Verify(context.Background(), raw)
		if e != nil {
			t.Fatal(e)
		}
		if id.Subject != sub || id.Nonce != "test-nonce" {
			t.Fatalf("wrong claims %+v", id)
		}
		if _, err := p.Verifier(&oidc.Config{ClientID: "wrong-client"}).Verify(context.Background(), raw); err == nil {
			t.Fatal("wrong audience accepted")
		}
		if _, err := p.Verifier(&oidc.Config{ClientID: "sbx", Now: func() time.Time { return time.Now().Add(2 * time.Hour) }}).Verify(context.Background(), raw); err == nil {
			t.Fatal("expired identity token accepted")
		}
		if status, _ = exchange(t, h, code, verifier); status != 400 {
			t.Fatal("code replay accepted")
		}
	}
	code := authCode(t, h, "alice", verifier)
	if status, _ := exchange(t, h, code, strings.Repeat("x", 43)); status != 400 {
		t.Fatal("wrong PKCE accepted")
	}
	if status, _ := exchange(t, h, code, verifier); status != 400 {
		t.Fatal("failed exchange must consume code")
	}
}
func TestExpiredCodeAndLoopbackOnly(t *testing.T) {
	s, h := issuer(t)
	v := strings.Repeat("v", 43)
	code := authCode(t, h, "alice", v)
	s.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	if status, _ := exchange(t, h, code, v); status != 400 {
		t.Fatal("expired code accepted")
	}
	if _, e := New("http://0.0.0.0:9000", "sbx"); e == nil {
		t.Fatal("nonloopback issuer accepted")
	}
	r := httptest.NewRequest("GET", "/jwks", nil)
	r.RemoteAddr = "192.0.2.1:2000"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("remote fixture access accepted")
	}
	r = httptest.NewRequest("GET", "http://attacker.example/jwks", nil)
	r.RemoteAddr = "127.0.0.1:2000"
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("DNS rebinding host accepted")
	}
}
