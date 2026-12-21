package websso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func captureCallbackLog(t *testing.T, f *fixture) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	f.s.callbackLog = log.New(&buf, "", 0)
	return &buf
}

func TestCallbackExchangeDiagnosticsAreBoundedAndRedacted(t *testing.T) {
	const private = "private-provider-content-must-never-be-logged"
	for _, tc := range []struct {
		name, class  string
		status       int
		err          error
		providerCode string
	}{
		{"timeout", "timeout", 0, context.DeadlineExceeded, ""},
		{"cancelled", "cancelled", 0, context.Canceled, ""},
		{"network", "network", 0, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(private)}, ""},
		{"provider_unknown_code", "provider_4xx", 400, nil, private + "\nspoofed-log"},
		{"provider_invalid_client", "provider_4xx_invalid_client", 401, nil, "invalid_client"},
		{"provider_invalid_grant", "provider_4xx_invalid_grant", 400, nil, "invalid_grant"},
		{"provider_unauthorized_client", "provider_4xx_unauthorized_client", 400, nil, "unauthorized_client"},
		{"provider_outage", "provider_5xx", 503, nil, "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			buf := captureCallbackLog(t, f)
			q, c := f.begin()
			body, err := json.Marshal(map[string]string{"error": tc.providerCode, "error_description": private})
			if err != nil {
				t.Fatal(err)
			}
			f.s.oauth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
			f.s.oidcClient = &http.Client{Transport: terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}
			w := f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=private-auth-code", c, nil)
			expectLoginError(t, w, "failed", "/console/")
			got := buf.String()
			if got != "sso_callback stage=exchange class="+tc.class+"\n" {
				t.Fatalf("missing bounded diagnostic: %q", got)
			}
			for _, secret := range []string{private, "private-auth-code", q.Get("state"), q.Get("nonce"), q.Get("code_challenge"), c.Value, f.s.cfg.ClientSecret, f.s.cfg.BridgeKey} {
				if secret != "" && strings.Contains(got, secret) {
					t.Fatal("diagnostic exposed private material")
				}
			}
		})
	}
}

func TestCallbackTokenDiagnosticsDoNotLogTokenContents(t *testing.T) {
	const private = "private-token-content"
	for _, tc := range []struct {
		name, stage, class string
		token              any
	}{
		{"missing", "id_token", "missing", nil},
		{"oversized", "id_token", "oversized", strings.Repeat(private, 1000)},
		{"invalid", "verify", "invalid_token", private},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			buf := captureCallbackLog(t, f)
			q, c := f.begin()
			body, err := json.Marshal(map[string]any{"access_token": private, "token_type": "Bearer", "id_token": tc.token})
			if err != nil {
				t.Fatal(err)
			}
			f.s.oidcClient = &http.Client{Transport: terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}
			w := f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=private-auth-code", c, nil)
			expectLoginError(t, w, "failed", "/console/")
			want := "sso_callback stage=" + tc.stage + " class=" + tc.class + "\n"
			if got := buf.String(); got != want {
				t.Fatalf("unbounded or wrong diagnostic: %q", got)
			}
		})
	}
}

func TestCallbackDiagnosticsPreserveAuthorizationAndClaimChecks(t *testing.T) {
	for _, tc := range []struct {
		name, query, stage, class, reason string
		prepare                           func(*fixture)
	}{
		{"parameters", "&code=alice&code=private-extra", "request", "invalid_parameters", "failed", nil},
		{"provider_denial", "&error=access_denied&error_description=private-provider-description", "authorization", "provider_denied", "denied", nil},
		{"nonce", "&code=alice", "claims", "nonce_mismatch", "failed", func(f *fixture) { f.claims = map[string]any{"nonce": "private-wrong-nonce"} }},
		{"subject", "&code=alice", "claims", "subject_missing", "failed", func(f *fixture) { f.claims = map[string]any{"sub": ""} }},
		{"expired_token", "&code=alice", "verify", "expired", "failed", func(f *fixture) { f.claims = map[string]any{"exp": time.Now().Add(-time.Hour).Unix()} }},
		{"pkce", "&code=alice", "exchange", "provider_4xx_invalid_grant", "failed", func(f *fixture) { f.challenge = "private-wrong-challenge" }},
		{"membership", "&code=alice", "identity", "denied", "denied", func(f *fixture) { f.revoked["alice"] = true }},
		{"control_unavailable", "&code=alice", "identity", "unavailable", "unavailable", func(f *fixture) { f.controlStatus = 503 }},
		{"capacity", "&code=alice", "session", "capacity", "unavailable", func(f *fixture) {
			for i := 0; i < maxSessions; i++ {
				f.s.sessions[strings.Repeat("s", i+1)] = &session{expires: time.Now().Add(time.Hour)}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			buf := captureCallbackLog(t, f)
			q, c := f.begin()
			if tc.prepare != nil {
				f.mu.Lock()
				f.s.mu.Lock()
				tc.prepare(f)
				f.s.mu.Unlock()
				f.mu.Unlock()
			}
			w := f.request("GET", "/auth/callback?state="+q.Get("state")+tc.query, c, nil)
			expectLoginError(t, w, tc.reason, "/console/")
			want := "sso_callback stage=" + tc.stage + " class=" + tc.class + "\n"
			if got := buf.String(); got != want {
				t.Fatalf("unbounded or wrong diagnostic: %q", got)
			}
		})
	}
}

func TestCallbackTransactionDiagnosticsAndSuccessAreRedacted(t *testing.T) {
	f := setup(t)
	buf := captureCallbackLog(t, f)
	q, c := f.begin()
	w := f.request("GET", "/auth/callback?state=private-wrong-state&code=private-code", c, nil)
	expectLoginError(t, w, "expired", "/console/")
	if got := buf.String(); got != "sso_callback stage=transaction class=missing_or_mismatched\n" {
		t.Fatal("unexpected transaction diagnostic", got)
	}
	buf.Reset()
	f.s.mu.Lock()
	tx := f.s.transactions[q.Get("state")]
	tx.expires = time.Now().Add(-time.Second)
	f.s.transactions[q.Get("state")] = tx
	f.s.mu.Unlock()
	w = f.request("GET", "/auth/callback?state="+q.Get("state")+"&code=alice", c, nil)
	expectLoginError(t, w, "expired", "/console/")
	if got := buf.String(); got != "sso_callback stage=transaction class=expired\n" {
		t.Fatal("unexpected expiry diagnostic", got)
	}
	buf.Reset()
	f.login("alice")
	if got := buf.String(); got != "sso_callback stage=complete class=success\n" {
		t.Fatal("success diagnostic contains unexpected detail", got)
	}
}
