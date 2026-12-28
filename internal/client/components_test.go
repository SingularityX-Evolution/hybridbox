package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCLIOriginAndBackoff(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed cross-origin redirect") }))
	defer target.Close()
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/redirect" {
			if r.Header.Get("X-HBX-Client-Version") != "unknown" {
				t.Error("unsafe version header")
			}
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(404)
	}))
	defer control.Close()
	cfg := Config{URL: control.URL, CAFile: caFile(t, control)}
	c, err := NewCLI(cfg, "v1.0.0\nSecret")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, path := range []string{target.URL, "/v1/redirect", "//example.org/v1/redirect"} {
		if c.Do(t.Context(), "GET", path, nil, nil, "") == nil {
			t.Fatal("destination not rejected")
		}
	}
	var r Reporter
	for i := 1; i <= 4; i++ {
		r.next = time.Time{}
		r.Try(t.Context(), cfg, func(ctx context.Context, c *Client) error {
			return c.Do(ctx, "POST", "/v1/component-status", nil, nil, "")
		})
		deadline := time.Now().Add(2 * time.Second)
		for r.busy.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if r.busy.Load() || r.failures != i || time.Until(r.next) < min(30*time.Second<<i, 5*time.Minute)-2*time.Second {
			t.Fatalf("missing backoff %d", i)
		}
		r.Try(t.Context(), cfg, func(context.Context, *Client) error { t.Error("ignored backoff"); return fmt.Errorf("failed") })
	}
}
