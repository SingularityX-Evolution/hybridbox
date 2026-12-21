// Package devidp is an explicitly development-only, loopback OIDC issuer.
// It exercises real authorization-code + S256 PKCE and signed ID tokens.
package devidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type code struct {
	Subject, ClientID, Redirect, Challenge, Nonce string
	Expires                                       time.Time
}
type Server struct {
	issuer, clientID string
	host             string
	key              *rsa.PrivateKey
	signer           jose.Signer
	mu               sync.Mutex
	codes            map[string]code
	now              func() time.Time
}

func New(issuer, clientID string) (*Server, error) {
	u, e := url.Parse(issuer)
	if e != nil || u.Scheme != "http" || !loopback(u.Hostname()) || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.User != nil || clientID == "" {
		return nil, fmt.Errorf("development issuer must be an HTTP loopback origin with a client ID")
	}
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		return nil, e
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "development"))
	if e != nil {
		return nil, e
	}
	return &Server{issuer: strings.TrimRight(issuer, "/"), host: u.Host, clientID: clientID, key: key, signer: signer, codes: make(map[string]code), now: time.Now}, nil
}
func loopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	h, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || !loopback(h) {
		http.Error(w, "development issuer accepts loopback requests only", http.StatusForbidden)
		return
	}
	if !strings.EqualFold(r.Host, s.host) {
		http.Error(w, "development issuer host mismatch", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		respond(w, 200, map[string]any{"issuer": s.issuer, "authorization_endpoint": s.issuer + "/authorize", "token_endpoint": s.issuer + "/token", "jwks_uri": s.issuer + "/jwks", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}})
	case "/jwks":
		respond(w, 200, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "development", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(s.key.E)).Bytes())}}})
	case "/authorize":
		s.authorize(w, r)
	case "/token":
		s.token(w, r)
	default:
		http.NotFound(w, r)
	}
}
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", 405)
		return
	}
	q := r.URL.Query()
	redirect, e := url.Parse(q.Get("redirect_uri"))
	challenge, ce := base64.RawURLEncoding.DecodeString(q.Get("code_challenge"))
	if e != nil || redirect.Scheme != "http" || !loopback(redirect.Hostname()) || redirect.User != nil || redirect.Fragment != "" || q.Get("client_id") != s.clientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || ce != nil || len(challenge) != 32 || q.Get("state") == "" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "invalid authorization request", 400)
		return
	}
	subject := q.Get("subject")
	if subject != "alice" && subject != "bob" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		const page = `<!doctype html><title>hybridbox development identity</title><h1>Development identities only</h1><p>This issuer is only for local testing.</p>{{range .}}<p><a href="{{.URL}}">Continue as {{.Name}}</a></p>{{end}}`
		choices := []struct{ Name, URL string }{}
		for _, n := range []string{"alice", "bob"} {
			q.Set("subject", n)
			choices = append(choices, struct{ Name, URL string }{n, "/authorize?" + q.Encode()})
		}
		_ = template.Must(template.New("login").Parse(page)).Execute(w, choices)
		return
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		http.Error(w, "randomness unavailable", 500)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	for k, v := range s.codes {
		if !s.now().Before(v.Expires) {
			delete(s.codes, k)
		}
	}
	s.codes[id] = code{subject, s.clientID, redirect.String(), q.Get("code_challenge"), q.Get("nonce"), s.now().Add(2 * time.Minute)}
	s.mu.Unlock()
	dest := redirect.Query()
	dest.Set("code", id)
	dest.Set("state", q.Get("state"))
	redirect.RawQuery = dest.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if e := r.ParseForm(); e != nil {
		respond(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	s.mu.Lock()
	c, ok := s.codes[r.Form.Get("code")]
	delete(s.codes, r.Form.Get("code"))
	s.mu.Unlock()
	v := r.Form.Get("code_verifier")
	sum := sha256.Sum256([]byte(v))
	validVerifier := len(v) >= 43 && len(v) <= 128
	for _, c := range v {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~", c) {
			validVerifier = false
		}
	}
	if !ok || !s.now().Before(c.Expires) || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != c.ClientID || r.Form.Get("redirect_uri") != c.Redirect || !validVerifier || base64.RawURLEncoding.EncodeToString(sum[:]) != c.Challenge {
		respond(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	now := s.now()
	claims := map[string]any{"iss": s.issuer, "sub": c.Subject, "aud": c.ClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": c.Nonce, "name": c.Subject}
	payload, e := json.Marshal(claims)
	if e != nil {
		http.Error(w, "encode", 500)
		return
	}
	signed, e := s.signer.Sign(payload)
	if e != nil {
		http.Error(w, "sign", 500)
		return
	}
	token, e := signed.CompactSerialize()
	if e != nil {
		http.Error(w, "serialize", 500)
		return
	}
	respond(w, 200, map[string]any{"id_token": token, "access_token": token, "token_type": "Bearer", "expires_in": 3600})
}
