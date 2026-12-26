package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestLoginRejectsUnsafeProviderEndpoint(t *testing.T) {
	const base = "https://issuer.example.org/auth?p="
	for _, r := range "\t\n\r \x00\x1f\x7f\u00a0\"'<>`\\" {
		if safeLoginURL(base + string(r)) {
			t.Errorf("accepted raw %U", r)
		}
	}
	if !safeLoginURL(base + "a%20b%22") {
		t.Fatal("rejected encoded value")
	}
	original, tty := openBrowser, isTerminal
	defer func() { openBrowser, isTerminal = original, tty }()
	isTerminal = func(io.Writer) bool { return true }
	openBrowser = func(string) error { t.Fatal("unexpected browser launch"); return nil }
	for _, bad := range []string{"raw space", `raw"quote`} {
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			issuer := "http://" + r.Host
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": base + bad, "token_endpoint": issuer + "/token"})
		}))
		defer provider.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := run(ctx, []string{"login", "--config", filepath.Join(t.TempDir(), "client.json"), "--url", "https://control.example.org", "--issuer", provider.URL}, &bytes.Buffer{}, io.Discard, io.Discard)
		cancel()
		if err == nil || err.Error() != "unsafe OIDC endpoint" {
			t.Fatalf("endpoint not refused at discovery: %v", err)
		}
	}
}

func TestGlobalsRespectOptionValues(t *testing.T) {
	t.Setenv("HBX_NO_AUTO_JSON", "1")
	t.Setenv("HBX_CONFIG", "")
	for _, tc := range []struct {
		input, rest string
		json, quiet bool
	}{
		{"login --client-id -q --no-browser", "login --client-id -q --no-browser", false, false},
		{"snapshot create dev --name -q --wait -ojson", "snapshot create dev --name -q --wait", true, false},
		{"--json exec dev --cwd --config -- echo -otext -q", "exec dev --cwd --config -- echo -otext -q", true, false},
		{"metering adjust --reason --json -q", "metering adjust --reason --json", false, true},
		{"mcp init claude --project --path -q --dry-run -ojson", "mcp init claude --project --path -q --dry-run", true, false},
		{"mcp --project --json -q", "mcp --project --json", false, true},
		{"update --version -q --check --json", "update --version -q --check", true, false},
		{"control backup --output -q -ojson", "control backup --output -q", true, false},
		{"create --wait --json --no-wait -otext -q", "create --wait --no-wait", false, true},
		{"-ojson ls", "ls", true, false},
	} {
		a := app{out: io.Discard}
		rest, err := a.globals(strings.Fields(tc.input))
		if err != nil || !slices.Equal(rest, strings.Fields(tc.rest)) || a.json != tc.json || a.quiet != tc.quiet || a.explicitConfig {
			t.Errorf("%s: rest=%q json=%v quiet=%v err=%v", tc.input, rest, a.json, a.quiet, err)
		}
	}
}

func TestBareConfigAndProjectSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := client.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("HBX_CONFIG", "client.json")
	for _, args := range [][]string{{"login"}, {"project", "use", "dev", "--config", "client.json"}, {"--config", "./client.json", "login"}} {
		var a app
		if _, err := a.globals(args); err != nil || !filepath.IsAbs(a.config) || filepath.Dir(a.config) == "." || filepath.Base(a.config) != "client.json" {
			t.Fatalf("config not normalized: %q %v", a.config, err)
		}
	}
	for _, raw := range []string{"../config", "dir/../config", `dir\..\config`, `C:client.json`, `D:`} {
		if _, err := absoluteConfigPath(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
		var a app
		if _, err := a.globals([]string{"--config", raw, "login"}); err == nil {
			t.Errorf("accepted config %s", raw)
		}
		if err := run(t.Context(), []string{"mcp", "init", "cursor", "--path", raw, "--dry-run"}, nil, io.Discard, io.Discard); err == nil {
			t.Errorf("accepted settings %s", raw)
		}
	}
	for _, tc := range []struct {
		target, path string
		opts         []string
	}{
		{"claude", ".mcp.json", []string{"--project"}},
		{"cursor", ".cursor/mcp.json", []string{"--project"}},
		{"opencode", "opencode.json", []string{"--project"}},
		{"cursor", "client-settings.json", []string{"--path", "client-settings.json"}},
		{"cursor", "dot.json", []string{"--path", "./dot.json"}},
	} {
		args := append([]string{"mcp", "init", tc.target, "--hbx-bin", "hbx"}, tc.opts...)
		for range 2 {
			if err := run(t.Context(), args, nil, io.Discard, io.Discard); err != nil {
				t.Fatal(tc.target, err)
			}
		}
		if st, err := os.Stat(tc.path); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
			t.Fatalf("settings permissions %v %v", st, err)
		}
	}
	fixture := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects":
			fmt.Fprint(w, `[{"id":"dev","org_id":"team"}]`)
		case "/v1/identity":
			fmt.Fprint(w, `{"subject":"owner","project":"dev","org_id":"team"}`)
		default:
			http.NotFound(w, r)
		}
	})
	cfg, err := client.Load(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs("client.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := callRemoteCLI("client.json", []string{"project", "use", "dev"}, ""); err != nil {
		t.Fatal(err)
	}
	if saved, err := client.Load(path); err != nil || saved.Project != "dev" {
		t.Fatal("bare project selection not persisted", err)
	}
}

func TestWindowsReplacementSequence(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "hbx.exe")
	old := dest + ".old"
	staged := dest + ".new"
	put := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0755); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatal(path, err)
		}
	}
	busy := func(string) error { return os.ErrPermission }
	put(dest, "first")
	put(staged, "second")
	if err := replaceWindowsExecutable(dest, staged, busy); err != nil {
		t.Fatal(err)
	}
	check(old, "first")
	check(dest, "second")
	put(staged, "third")
	if err := replaceWindowsExecutable(dest, staged, busy); !errors.Is(err, os.ErrPermission) {
		t.Fatal("locked backup accepted", err)
	}
	check(dest, "second")
	check(staged, "third")
	if err := replaceWindowsExecutable(dest, staged, os.Remove); err != nil {
		t.Fatal(err)
	}
	check(dest, "third")
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatal("left stale backup")
	}
	// A missing staged file forces the second rename to fail.
	if err := replaceWindowsExecutable(dest, staged, os.Remove); err == nil {
		t.Fatal("missing staged file accepted")
	}
	check(dest, "third")
	put(staged, "fourth")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	if err := replaceWindowsExecutable(dest, staged, os.Remove); err == nil {
		t.Fatal("removed directory")
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dest, old); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlink permission unavailable")
		}
		t.Fatal(err)
	}
	if err := replaceWindowsExecutable(dest, staged, os.Remove); err == nil {
		t.Fatal("removed symlink")
	}
	if st, err := os.Lstat(old); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("link changed")
	}
	check(dest, "third")
	check(staged, "fourth")
}

func TestFishCompletionArguments(t *testing.T) {
	out, _, err := callRemoteCLI("unused", []string{"completion", "fish"}, "")
	if err != nil || strings.Contains(out, "[2..-1]") {
		t.Fatal(err, out)
	}
	for _, part := range []string{"commandline -ct", `test -n "$current"`, `"$words[-1]" = "$current"`, "set -e words[-1]", "if test (count $words) -ge 2", "hbx __complete words $words[2..]", "hbx __complete words 2>"} {
		if !strings.Contains(out, part) {
			t.Fatalf("missing %s", part)
		}
	}
}

func TestPlacementAdmissionAndManifestArch(t *testing.T) {
	now := time.Now()
	node := func(id, arch string) protocol.Node {
		return protocol.Node{
			ID: id, OwnerKind: "project", AccessVerifiedAt: now, Limits: &protocol.NodeLimits{}, LastSeen: now,
			Status:       &protocol.NodeStatus{Phase: "ready", CheckedAt: now},
			Capabilities: []protocol.Capability{{Runtime: "linux-firecracker", Arch: arch, Available: true, NetworkIsolation: true}},
		}
	}
	valid := node("selected", "arm64")
	var candidates []protocol.Node
	for _, edit := range []func(*protocol.Node){
		func(n *protocol.Node) { n.AccessVerifiedAt = time.Time{} },
		func(n *protocol.Node) { n.Limits = nil },
		func(n *protocol.Node) { n.Status.CheckedAt = now.Add(-31 * time.Second) },
		func(n *protocol.Node) { n.Status.CheckedAt = now.Add(time.Hour) },
		func(n *protocol.Node) { n.Status.CheckedAt = time.Time{} },
	} {
		bad := node("excluded", "arm64")
		edit(&bad)
		if placementReady(bad, "", now) {
			t.Fatal("ineligible project node")
		}
		candidates = append(candidates, bad)
	}
	candidates = append(candidates, valid, node("other", "amd64"))
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/catalog":
			json.NewEncoder(w).Encode(protocol.Catalog{Nodes: candidates})
		case "/v1/sandboxes":
			var req protocol.Sandbox
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&req) != nil || req.NodeID != valid.ID || req.Environment.Arch != "arm64" {
				t.Error("wrong placement")
			}
			fmt.Fprint(w, `{"id":"op-created","state":"pending"}`)
		default:
			http.NotFound(w, r)
		}
	})
	manifest := filepath.Join(t.TempDir(), "environment.json")
	if err := os.WriteFile(manifest, []byte(`{"id":"dev","arch":"arm64"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, _, err := callRemoteCLI(config, []string{"create", "dev", "--environment", manifest, "--no-wait"}, ""); err != nil || !strings.Contains(out, "op-created") {
		t.Fatal(out, err)
	}
}

func TestGetSanitizesPortsAndUnknownCreator(t *testing.T) {
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/catalog":
			box := protocol.Sandbox{ID: "box", NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "node", VsockForwards: []protocol.VsockForward{{GuestPort: 88}}}, ListeningPorts: []protocol.ListeningPort{
				{Address: "127.0.0.1", Port: 8080, Process: "web\x1b\n"},
				{Address: "127.0.0.1", Port: 22, Process: "blocked"},
				{Address: "127.0.0.1", Port: 88, Process: "reserved"},
				{Address: "bad", Port: 8090, Process: "untrusted"},
			}}
			json.NewEncoder(w).Encode(protocol.Catalog{Sandboxes: []protocol.Sandbox{box}})
		case "/v1/egress/nodes":
			fmt.Fprint(w, `{"nodes":[{"node_id":"node","status":{"state":""}}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	for _, mode := range []string{"-ojson", "-otext"} {
		out, _, err := callRemoteCLI(cfg, []string{"get", "box", mode}, "")
		if err != nil || !strings.Contains(out, "unknown") || !strings.Contains(out, "8080") || !strings.Contains(out, "web") {
			t.Fatal(out, err)
		}
		for _, bad := range []string{"blocked", "reserved", "untrusted", "\x1b", `\u001b`} {
			if strings.Contains(out, bad) {
				t.Fatal(out)
			}
		}
	}
}
