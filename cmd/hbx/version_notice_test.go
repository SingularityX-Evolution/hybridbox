package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
)

func advisoryServer(t *testing.T, handler http.HandlerFunc) client.Config {
	t.Helper()
	h := httptest.NewTLSServer(handler)
	t.Cleanup(h.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return client.Config{URL: h.URL, CAFile: ca, Token: "fixture"}
}

func discoveryResponse(w http.ResponseWriter) {
	fmt.Fprintf(w, `{"updates":{"schema":1,"revision":7,"channel":"stable","component_status_v1":true,"targets":[{"role":"cli","os":%q,"arch":%q,"latest_version":"v1.6.0","recommended_version":"v1.4.1","security_version":"v1.4.0","protocol_min":1,"protocol_max":2,"release_seq":20,"rollout_percent":5,"drain_deadline":"2027-01-31T00:00:00Z"}]}}`, runtime.GOOS, runtime.GOARCH)
}

func noticeHome(t *testing.T) string {
	t.Helper()
	old, enabled, tty := version, enableNotices, isTerminal
	t.Cleanup(func() { version, enableNotices, isTerminal = old, enabled, tty })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HBX_NO_UPDATE_CHECK", "")
	t.Setenv("HBX_UPDATE_MODE", "")
	version, enableNotices, isTerminal = "v1.3.0", true, func(io.Writer) bool { return true }
	return home
}

func TestLegacyDiscoveryAfterLongCommand(t *testing.T) {
	home := noticeHome(t)
	var probes, checks atomic.Int32
	cfg := advisoryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/v1/discovery?updates=1" {
			t.Error("unexpected discovery request")
		}
		probes.Add(1)
		fmt.Fprint(w, `{"api_version":"v1","version":"v1.3.0","oidc_issuer":"","oidc_client_id":""}`)
	})
	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		fmt.Fprint(w, `{"tag_name":"v1.5.0"}`)
	}))
	defer releases.Close()
	t.Setenv("HBX_UPDATE_API_URL", releases.URL)
	var out, diag bytes.Buffer
	a := app{config: filepath.Join(home, ".hbx", "client.json"), out: &out, errout: &diag}
	if err := client.Save(a.config, cfg); err != nil {
		t.Fatal(err)
	}
	finish := a.versionNotice(t.Context(), "list")
	time.Sleep(320 * time.Millisecond) // Foreground command outlives the 260ms discovery budget.
	finish()
	if probes.Load() != 1 || checks.Load() != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "hbx v1.5.0 available") {
		t.Fatalf("discovery %d, release checks %d, stdout %q, stderr %q", probes.Load(), checks.Load(), out.String(), diag.String())
	}
	raw, err := client.ReadPrivateFile(filepath.Join(home, ".hbx", "update-check.json"), 4096)
	var cached notice
	if err != nil || json.Unmarshal(raw, &cached) != nil || cached.Latest != "v1.5.0" {
		t.Fatalf("bad fallback cache: %s %v", raw, err)
	}
}

func TestFutureRecommendationCache(t *testing.T) {
	home := noticeHome(t)
	var diag bytes.Buffer
	a := app{errout: &diag}
	p := &component.Policy{Schema: 1, Revision: 1, Channel: "stable", Targets: []component.Target{{
		Role: "cli", OS: runtime.GOOS, Arch: runtime.GOARCH, Latest: "v1.5.0", Recommended: "v1.5.0", ProtocolMin: 1, ProtocolMax: 1, ReleaseSeq: 1,
	}}}
	show := func() { a.showRecommendation("https://control.example", p) }
	show()
	paths, err := filepath.Glob(filepath.Join(home, ".hbx", "recommend-*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatal("missing recommendation cache", err)
	}
	raw, _ := json.Marshal(notice{Checked: time.Now().Add(time.Hour), Latest: "v1.5.0"})
	if err := client.WritePrivateFile(paths[0], raw); err != nil {
		t.Fatal(err)
	}
	diag.Reset()
	show()
	show()
	if strings.Count(diag.String(), "Recommended update") != 1 {
		t.Fatal("future cache should be refreshed exactly once", diag.String())
	}
}

func TestControlRecommendationTTY(t *testing.T) {
	home := noticeHome(t)
	var requests atomic.Int32
	cfg := advisoryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/v1/discovery?updates=1" || r.Header.Get("Authorization") != "" || r.Header.Get("X-HBX-Client-Version") != "v1.3.0" || r.Header.Get("X-HBX-Client-Role") != "cli" || r.Header.Get("X-HBX-Client-Protocol") != "v1" {
			t.Error("unscoped discovery")
		}
		requests.Add(1)
		discoveryResponse(w)
	})
	var out, diag bytes.Buffer
	a := app{config: filepath.Join(home, ".hbx", "client.json"), out: &out, errout: &diag}
	if err := client.Save(a.config, cfg); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"self-test", "update", "mcp", "__complete", "completion", "daemon", "terminal", "ssh", "ssh-proxy", "ssh-config", "exec", "connect", "port-forward", "bds"} {
		a.versionNotice(t.Context(), cmd)()
	}
	a.json = true
	a.versionNotice(t.Context(), "list")()
	a.json, a.quiet = false, true
	a.versionNotice(t.Context(), "list")()
	a.quiet = false
	t.Setenv("HBX_UPDATE_MODE", "off")
	a.versionNotice(t.Context(), "list")()
	t.Setenv("HBX_UPDATE_MODE", "")
	for _, w := range []io.Writer{&out, &diag} {
		isTerminal = func(test io.Writer) bool { return test != w }
		a.versionNotice(t.Context(), "list")()
	}
	if requests.Load() != 0 || out.Len()+diag.Len() != 0 {
		t.Fatal("noninteractive notice")
	}
	isTerminal = func(io.Writer) bool { return true }
	for range 2 {
		a.versionNotice(t.Context(), "list")()
	}
	if requests.Load() != 1 || out.Len() != 0 || strings.Count(diag.String(), "Security update") != 1 || !strings.Contains(diag.String(), "v1.3.0 → v1.4.1") || !strings.Contains(diag.String(), "2027-01-31T00:00:00Z") {
		t.Fatal("unexpected notice", out.String(), diag.String())
	}
}

func TestComponentDaemonHeartbeatIsolation(t *testing.T) {
	arrived := make(chan component.Status, 2)
	finish := make(chan struct{})
	defer close(finish)
	var attempts atomic.Int32
	cfg := advisoryServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case "/v1/discovery?updates=1":
			discoveryResponse(w)
		case "/v1/egress/nodes":
			var req egress.Registration
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if d.Decode(&req) != nil || len(req.Features) != 1 || req.Features[0] != "proxy_public_web" || r.Header.Get("X-HBX-Client-Version") != "" {
				t.Error("changed heartbeat")
			}
			w.Header().Set("X-HBX-Egress-Epoch", "7")
			fmt.Fprint(w, "{}")
		case "/v1/component-status":
			var v component.Status
			if json.NewDecoder(r.Body).Decode(&v) != nil {
				t.Error("bad status")
			}
			attempts.Add(1)
			arrived <- v
			<-finish
			w.WriteHeader(429)
		default:
			t.Error("unexpected endpoint")
		}
	})
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	observeDaemon(t.Context(), c, cfg, component.Notify, func() int { return 4 }, component.Build{Version: "v1.2.3"}, func() string { return strings.Repeat("a", 64) })
	heartbeat := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		defer cancel()
		if err := c.Do(ctx, "POST", "/v1/egress/nodes", egress.Registration{NodeID: "creator", InstanceID: "daemon-a", Features: []string{"proxy_public_web"}}, nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat()
	select {
	case v := <-arrived:
		if v.InstanceID != "daemon-a" || v.LeaseEpoch != 7 || v.ActiveStreams != 4 || v.Role != "daemon" || v.Version != "v1.2.3" {
			t.Fatal(v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("status not sent")
	}
	for range 4 {
		heartbeat()
	}
	if attempts.Load() != 1 {
		t.Fatal("concurrent telemetry attempts")
	}
}
