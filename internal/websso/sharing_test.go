package websso

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSharingRoutesForwardOnlyCurrentSessionIdentity(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	token := f.s.sessions[cookie.Value].token
	var calls []string
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("X-Sbx-Bridge-Key") != "" {
			t.Error("browser credentials crossed the sharing boundary")
		}
		if r.URL.Path == "/v1/identity" {
			respond(w, 200, Identity{Subject: "alice", Role: "operator", Project: "test-project"})
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		if r.URL.Path == "/v1/members" {
			respond(w, 200, []map[string]string{{"subject": "bob", "role": "operator"}})
			return
		}
		respond(w, 200, map[string]any{"shares": []map[string]string{{"subject": "bob", "permission": "use"}}})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
	for _, tc := range []struct{ method, path, body, want string }{
		{"GET", "/api/members", "", "GET /v1/members "},
		{"GET", "/api/sandboxes/sbx-test/shares", "", "GET /v1/sandboxes/sbx-test/shares "},
		{"POST", "/api/sandboxes/sbx-test/shares", `{"subject":"bob","permission":"use"}`, `POST /v1/sandboxes/sbx-test/shares {"subject":"bob","permission":"use"}`},
		{"POST", "/api/sandboxes/sbx-test/shares/revoke", `{"subject":"bob"}`, `POST /v1/sandboxes/sbx-test/shares/revoke {"subject":"bob"}`},
	} {
		w := onboardingRequest(f.s, tc.method, tc.path, tc.body, cookie, csrf)
		if w.Code != 200 || len(calls) == 0 || calls[len(calls)-1] != tc.want {
			t.Fatalf("%s: status=%d body=%s calls=%v", tc.path, w.Code, w.Body.String(), calls)
		}
	}
	if f.forwarded != nil {
		t.Fatal("sharing request reached the legacy bridge")
	}
}

func TestSharingRoutesRejectCSRFAndPreserveControlDenial(t *testing.T) {
	f := setup(t)
	cookie, csrf := f.login("alice")
	path := "/api/sandboxes/sbx-test/shares"
	if w := onboardingRequest(f.s, "GET", path, "", nil, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := onboardingRequest(f.s, "POST", path, `{}`, cookie, "bad-csrf"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", path + "?token=forged", 400},
		{"GET", "/api/sandboxes/sbx-test/shares/extra", 404},
		{"GET", "/api/sandboxes/bad/id/shares", 404},
		{"PUT", path, 405},
		{"GET", path + "/revoke", 405},
		{"POST", "/api/members", 405},
	} {
		w := onboardingRequest(f.s, tc.method, tc.path, `{}`, cookie, csrf)
		if w.Code != tc.status {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	token := f.s.sessions[cookie.Value].token
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("session token missing")
		}
		if r.URL.Path == "/v1/identity" {
			respond(w, 200, Identity{Subject: "alice", Role: "operator", Project: "test-project"})
			return
		}
		respond(w, 403, map[string]string{"error": "sharing owner required"})
	}))
	defer control.Close()
	f.s.cfg.ControlURL, f.s.controlClient = control.URL, control.Client()
	w := onboardingRequest(f.s, "POST", path, `{"subject":"bob","permission":"use"}`, cookie, csrf)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "sharing owner required") {
		t.Fatalf("control denial bypassed: %d %s", w.Code, w.Body.String())
	}
}

func TestNativeFilesShareDowngradeRejectsCachedPeer(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	f.mu.Lock()
	f.sandboxUseDenied = true
	f.mu.Unlock()
	requireFileStatus(t, f.read("sbx-test"), 403)
	requireFileClosed(t, c)
	if c.calls.Load() != 1 {
		t.Fatal("cached peer executed after share downgrade")
	}
}

func TestNativeFilesShareCheckFailureClosesCachedPeer(t *testing.T) {
	f := setupFiles(t)
	requireFileStatus(t, f.read("sbx-test"), 200)
	c := <-f.clients
	f.mu.Lock()
	f.sandboxAccessStatus = 503
	f.mu.Unlock()
	requireFileStatus(t, f.read("sbx-test"), 503)
	requireFileClosed(t, c)
	if c.calls.Load() != 1 {
		t.Fatal("unavailable share policy reused cached authority")
	}
}

func TestTerminalUsesGrantWithoutResourcePolicyPolling(t *testing.T) {
	for _, mode := range []string{"unavailable", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			f := setupTerminal(t)
			f.s.terminalPolicy.checkInterval = 20 * time.Millisecond
			f.s.terminalPolicy.checkTimeout = 500 * time.Millisecond
			base := f.s.controlClient.Transport
			checks := make(chan struct{}, 10)
			var accessCalls atomic.Int32
			f.s.controlClient.Transport = terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/access") {
					accessCalls.Add(1)
					if mode == "blocked" {
						<-r.Context().Done()
						return nil, context.DeadlineExceeded
					}
					return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
				}
				response, err := base.RoundTrip(r)
				if r.URL.Path == "/v1/identity" && err == nil {
					select {
					case checks <- struct{}{}:
					default:
					}
				}
				return response, err
			})
			c, stream := f.connect(t)
			for range 4 {
				select {
				case <-checks:
				case <-time.After(time.Second):
					t.Fatal("valid terminal stopped its identity watchdog")
				}
			}
			stream.output <- protocol.TerminalMessage{Type: "output", Data: []byte("still connected")}
			if m := readWS(t, c); string(m.Data) != "still connected" {
				t.Fatalf("resource policy outage interrupted terminal: %+v", m)
			}
			if accessCalls.Load() != 0 || f.dials.Load() != 1 {
				t.Fatal("terminal must use its fresh grant and identity watchdog, without resource policy polling")
			}
		})
	}
}
