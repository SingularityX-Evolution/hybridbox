package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestGlobalModesAndErrors(t *testing.T) {
	t.Setenv("HBX_NO_AUTO_JSON", "")
	for _, tc := range []struct {
		args string
		json bool
	}{
		{"list", true}, {"ls -o text", false}, {"create dev --config file --json", true}, {"--output=json start one", true},
		{"snapshot list", true}, {"snapshot create", false}, {"metering adjust", false}, {"share list box", true}, {"remote list", true}, {"node status", true},
		{"project use dev", false}, {"exec dev -- echo --json", false}, {"mcp", false}, {"terminal", false}, {"daemon", false}, {"forward", false}, {"update", false},
	} {
		a := app{out: io.Discard}
		args, err := a.globals(strings.Fields(tc.args))
		if err != nil || a.json != tc.json {
			t.Fatal(tc.args, err)
		}
		if args[0] == "exec" && strings.Join(args, " ") != tc.args {
			t.Fatal("changed guest argv")
		}
	}
	for _, test := range []struct {
		args string
		code int
	}{{"list --unknown", 2}, {"rm box", 2}, {"snapshot delete snap-one", 2}, {"version -o yaml", 2}, {"get", 2}, {"list", 3}} {
		out, stderr, err := callRemoteCLI(filepath.Join(t.TempDir(), "missing"), strings.Fields("--json "+test.args), "")
		var report struct {
			Error errorDetail `json:"error"`
		}
		if out != "" || err == nil || json.Unmarshal([]byte(stderr), &report) != nil || report.Error.Code == "" || report.Error.Exit != test.code {
			t.Errorf("%s: %q %q %v", test.args, out, stderr, err)
		}
	}
	for status, want := range map[int]int{401: 3, 403: 3, 404: 4, 402: 5, 409: 5, 422: 5, 429: 75, 502: 75, 503: 75, 504: 75, 500: 1} {
		d := classify(fmt.Errorf("wrapped: %w", &client.Error{Status: status}))
		if d.Status != status || d.Exit != want || d.Retryable != (want == 75) {
			t.Fatal(status, d)
		}
	}
	if classify(&exitError{code: 42}).Exit != 42 || classify(context.DeadlineExceeded).Exit != 75 {
		t.Fatal("passthrough or deadline")
	}
	t.Setenv("HBX_NO_AUTO_JSON", "yes")
	var a app
	_, _ = a.globals([]string{"list"})
	if a.json {
		t.Fatal("ignored opt-out")
	}
}

func TestAccountAndHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HBX_CONFIG", "")
	t.Chdir(t.TempDir())
	path := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects":
			fmt.Fprint(w, `[{"id":"dev","name":"Research","org_id":"team"},{"id":"one","name":"same"},{"id":"two","name":"same"}]`)
		case "/v1/identity":
			json.NewEncoder(w).Encode(protocol.IdentityInfo{Project: r.Header.Get("X-HBX-Project"), OrgID: "team", Subject: "user"})
		default:
			http.NotFound(w, r)
		}
	})
	cfg, _ := client.Load(path)
	global := filepath.Join(home, defaultConfig)
	for _, p := range []string{global, defaultConfig, ".sbx/client.json", filepath.Join(home, ".sbx", "client.json")} {
		if err := client.Save(p, cfg); err != nil {
			t.Fatal(err)
		}
	}
	call := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(t.Context(), args, nil, &out, io.Discard)
		return out.String(), err
	}
	if _, err := call("project", "use", "same"); err == nil {
		t.Fatal("ambiguous project accepted")
	}
	if _, err := call("project", "use", "Research"); err != nil {
		t.Fatal(err)
	}
	got, err := client.Load(global)
	if err != nil || got.Project != "dev" || got.OrgID != "team" {
		t.Fatal("incorrect home selection")
	}
	if out, err := call("whoami", "--json"); err != nil || strings.Contains(out, cfg.Token) || !strings.Contains(out, `"project_id":"dev"`) {
		t.Fatal("identity")
	}
	if out, err := call("project", "ls"); err != nil || !strings.Contains(out, "* dev") {
		t.Fatal(out, err)
	}
	if _, err := call("logout"); err != nil {
		t.Fatal(err)
	}
	if out, err := call("whoami"); err != nil || strings.Contains(out, home) {
		t.Fatal("cwd fallback", err)
	}
	for range 2 {
		if _, err := call("logout", "--all"); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Symlink(path, global); err != nil {
		t.Fatal(err)
	}
	if _, err := call("logout"); err == nil {
		t.Fatal("accepted symlink")
	}
	if _, err = client.Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestSmartCreateInspectAndWait(t *testing.T) {
	env := protocol.Environment{ID: "debian-slim-arm64", Arch: "arm64", ImageSHA256: "abc"}
	n := protocol.Node{ID: "n", LastSeen: time.Now(), Status: &protocol.NodeStatus{Phase: "ready", Environments: []protocol.Environment{env}}, Capabilities: []protocol.Capability{{Arch: "arm64", Runtime: "mac-vz", Available: true, NetworkIsolation: true}}}
	box := protocol.Sandbox{ID: "box", Name: "dev", NodeID: n.ID, Runtime: "mac-vz", Observed: "running", ListeningPorts: []protocol.ListeningPort{{Address: "127.0.0.1", Port: 8080}}}
	op := protocol.Operation{ID: "op-test", Action: "create", SandboxID: "box", CreatedAt: time.Now(), State: "pending"}
	var polls, posts atomic.Int32
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/catalog":
			enc.Encode(protocol.Catalog{Nodes: []protocol.Node{n, {ID: "offline"}}, Sandboxes: []protocol.Sandbox{box}, Operations: []protocol.Operation{op}})
		case "/v1/sandboxes":
			if r.Method == "GET" {
				enc.Encode([]protocol.Sandbox{box})
				return
			}
			var req protocol.Sandbox
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.NodeID != n.ID || !protocol.ValidID(req.Name) || req.Environment != env || req.Runtime != "mac-vz" {
				t.Error("placement")
			}
			posts.Add(1)
			enc.Encode(op)
		case "/v1/sandboxes/box/actions":
			posts.Add(1)
			enc.Encode(op)
		case "/v1/operations/op-test":
			result := op
			if polls.Add(1) == 1 {
				result.State = "succeeded"
			}
			enc.Encode(result)
		default:
			http.NotFound(w, r)
		}
	})
	for _, args := range []string{"create --egress offline --json", "create named --egress offline --env-id sha256:abc --no-wait", "start dev --wait=false", "stop box --no-wait", "rm dev -y --no-wait"} {
		if _, _, err := callRemoteCLI(cfg, strings.Fields(args), ""); err != nil {
			t.Fatal(args, err)
		}
	}
	if polls.Load() != 1 || posts.Load() != 5 {
		t.Fatal("incorrect wait policy")
	}
	if _, _, err := callRemoteCLI(cfg, []string{"start", "dev", "--ready-timeout", "50ms"}, ""); err == nil || classify(err).Exit != 75 {
		t.Fatal("timeout", err)
	}
	if out, _, err := callRemoteCLI(cfg, []string{"get", "dev"}, ""); err != nil || !strings.Contains(out, `"port":8080`) || !strings.Contains(out, `"created_at":"`) {
		t.Fatal(out, err)
	}
	if out, _, err := callRemoteCLI(cfg, []string{"get", "box", "-o", "text"}, ""); err != nil || !strings.Contains(out, "Egress:") {
		t.Fatal(out, err)
	}
	if out, _, err := callRemoteCLI(cfg, []string{"__complete", "sandboxes"}, ""); err != nil || !strings.Contains(out, "dev") {
		t.Fatal(out, err)
	}
	old := isTerminal
	defer func() { isTerminal = old }()
	isTerminal = func(io.Writer) bool { return true }
	for _, input := range []string{"n\n", "YES\n"} {
		var stderr bytes.Buffer
		err := run(t.Context(), []string{"rm", "dev", "--config", cfg, "--no-wait"}, bytes.NewBufferString(input), io.Discard, &stderr)
		if (err == nil) != (input == "YES\n") || !strings.Contains(stderr.String(), "[y/N]") {
			t.Fatal(err)
		}
	}
	if posts.Load() != 7 {
		t.Fatal("unexpected mutations")
	}
}

func TestEnvFileAndBrowserPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vars")
	if err := os.WriteFile(path, []byte("# comment\nA='a=b'\nB=\"a b\"\n C=3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := execEnvironment(path, []string{"C=override"})
	if err != nil || !reflect.DeepEqual(got, map[string]string{"A": "a=b", "B": "a b", "C": "override"}) {
		t.Fatal("env parse")
	}
	if err = os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err = execEnvironment(path+".link", nil); err == nil {
		t.Fatal("env symlink")
	}
	_, stderr, err := callRemoteCLI("missing", []string{"exec", "dev", "-e", "1bad=private-value", "--", "true"}, "")
	if err == nil || classify(err).Exit != 2 || strings.Contains(stderr, "private-value") {
		t.Fatal("unsafe env error")
	}
	for raw, ok := range map[string]bool{"https://example.org/": true, "file:///etc/passwd": false, "http://example.org/": false, "http://localhost:8000": true, "http://[::1]": true, "https://user@example.org": false} {
		if safeLoginURL(raw) != ok {
			t.Fatal(raw)
		}
	}
}

func TestMCPInitMergeAndRefusals(t *testing.T) {
	for name := range mcpPaths {
		path := filepath.Join(t.TempDir(), "settings")
		initial := `{"keep":9007199254740993,"mcpServers":{"existing":{"command":"keep"}}}`
		if name == "codex" {
			initial = "# keep\n[mcp_servers.hybridbox]\ncommand='old' # inline\nargs=[\n'old',\n]\nenabled=true\n[other]\nvalue='keep'\n"
		}
		if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"mcp", "init", name, "--path", path, "--hbx-bin", "hbx", "--json"}
		if out, _, err := callRemoteCLI("user.json", append(args, "--dry-run"), ""); err != nil || !json.Valid([]byte(out)) || strings.Contains(out, "keep") {
			t.Fatal(name, err)
		}
		if b, _ := os.ReadFile(path); string(b) != initial {
			t.Fatal("dry run wrote config")
		}
		var first string
		for range 2 {
			if _, _, err := callRemoteCLI("user.json", args, ""); err != nil {
				t.Fatal(name, err)
			}
			b, _ := os.ReadFile(path)
			s := string(b)
			if !strings.Contains(s, "keep") || !strings.Contains(s, "--config") || !strings.Contains(s, "user.json") || first != "" && first != s {
				t.Fatal("merge mismatch", name)
			}
			if name == "codex" && (!strings.Contains(s, "# inline") || !strings.Contains(s, "enabled=true")) {
				t.Fatal("lost toml comment or setting")
			}
			first = s
		}
		if err := os.WriteFile(path, []byte("{bad"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := callRemoteCLI("user.json", args, ""); err == nil {
			t.Fatal("malformed settings accepted")
		}
		if b, _ := os.ReadFile(path); string(b) != "{bad" {
			t.Fatal("malformed settings changed")
		}
	}
}

func TestUpdateProgressSelection(t *testing.T) {
	var out, stderr bytes.Buffer
	a := app{out: &out, errout: &stderr}
	t.Setenv("HBX_PROGRESS", "line")
	if a.updateProgress(false) != &stderr || a.updateProgress(true) != nil {
		t.Fatal("unexpected progress writer")
	}
	t.Setenv("HBX_PROGRESS", "1")
	if a.updateProgress(true) != &stderr {
		t.Fatal("explicit daemon progress ignored")
	}
	a.json = true
	if a.updateProgress(true) != nil || a.updateProgress(false) != nil {
		t.Fatal("JSON enabled progress")
	}
	a.json = false
	a.quiet = true
	if a.updateProgress(false) != nil {
		t.Fatal("quiet enabled progress")
	}
}

func TestVerifiedUpdateOffline(t *testing.T) {
	name := releaseAsset("darwin", "arm64")
	if name != "hbx-darwin-arm64" || releaseAsset("windows", "amd64") != "hbx-windows-amd64.exe" {
		t.Fatal("asset")
	}
	var base string
	var tamper atomic.Bool
	name = releaseAsset(currentBuildInfo().OS, currentBuildInfo().Arch)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest", "/tags/v1.2.3":
			fmt.Fprintf(w, `{"tag_name":"v1.2.3","assets":[{"name":"SHA256SUMS","browser_download_url":"%s/sums"},{"name":"%s","browser_download_url":"%s/bin"}]}`, base, name, base)
		case "/sums":
			fmt.Fprintf(w, "%x  %s\n", sha256.Sum256([]byte("binary")), name)
		case "/bin":
			if tamper.Load() {
				fmt.Fprint(w, "corrupt")
			} else {
				fmt.Fprint(w, "binary")
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	base = srv.URL
	t.Setenv("HBX_UPDATE_API_URL", base+"/latest")
	t.Setenv("HBX_PROGRESS", "line")
	for _, flag := range []string{"--quiet", "--json"} {
		out, log, err := callRemoteCLI("unused", []string{"update", "--check", flag}, "")
		if err != nil || log != "" || flag == "--json" && !json.Valid([]byte(out)) {
			t.Fatalf("%s: %q %q %v", flag, out, log, err)
		}
	}
	if out, log, err := callRemoteCLI("unused", []string{"update", "--check"}, ""); err != nil || !strings.Contains(log, "Checking latest hbx release...") || strings.Contains(out, "Checking") {
		t.Fatalf("%q %q %v", out, log, err)
	}
	if out, _, err := callRemoteCLI("unused", []string{"update", "--check", "--json"}, ""); err != nil || !strings.Contains(out, "v1.2.3") {
		t.Fatal(err)
	}
	rel, err := fetchRelease(t.Context(), "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "hbx")
	if err = os.WriteFile(dest, []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	tamper.Store(true)
	if err = installRelease(t.Context(), rel, dest, nil); err == nil {
		t.Fatal("accepted mismatched binary")
	}
	if b, _ := os.ReadFile(dest); string(b) != "original" {
		t.Fatal("overwrote binary")
	}
	tamper.Store(false)
	var progress bytes.Buffer
	if err = installRelease(t.Context(), rel, dest, &progress); err != nil {
		t.Fatal(err)
	}
	if log := progress.String(); !strings.Contains(log, "100.0%") || !strings.Contains(log, "ETA 00:00\nVerifying SHA-256 checksum...\n") {
		t.Fatal(log)
	}
	if b, _ := os.ReadFile(dest); string(b) != "binary" {
		t.Fatal("missing binary")
	}
	if _, err = fetchRelease(t.Context(), "../v1.2.3"); err == nil || !errors.As(err, new(*cliError)) {
		t.Fatal("invalid tag")
	}
}

func TestMCPNewSettingsAndSymlink(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HBX_CONFIG", "env-config")
	args := []string{"mcp", "init", "codex", "--hbx-bin", "hbx", "--project"}
	var out bytes.Buffer
	if err := run(t.Context(), args, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(".codex/config.toml")
	if err != nil || !strings.Contains(string(b), `args = ["mcp"]`) || strings.Contains(string(b), "env-config") {
		t.Fatal("unexpected implicit configuration")
	}
	if err = os.Symlink(".codex/config.toml", "settings"); err != nil {
		t.Fatal(err)
	}
	if err = run(t.Context(), append(args, "--path", "settings"), nil, &out, io.Discard); err == nil {
		t.Fatal("accepted symlink")
	}
}

func TestCompletionAndReleaseInputs(t *testing.T) {
	if out, _, err := callRemoteCLI("missing", []string{"__complete", "words", "login"}, ""); err != nil || !strings.Contains(out, "\n--offline-access\n") {
		t.Fatalf("login completion missing --offline-access: %v", err)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		out, _, err := callRemoteCLI("missing", []string{"completion", shell}, "")
		if err != nil || !strings.Contains(out, "__complete") {
			t.Error(shell, err)
		}
	}
	if out, _, err := callRemoteCLI("missing", []string{"__complete", "nodes"}, ""); err != nil || out != "" {
		t.Fatal("completion should be silent")
	}
	for _, tag := range []string{"v1.2", "v1.02.3", "v1.2.3+build", "v1.2.3-01"} {
		if releaseTag(tag) {
			t.Fatal("invalid tag", tag)
		}
	}
	if !releaseTag("v1.2.3-beta.1") {
		t.Fatal("prerelease rejected")
	}
	line := strings.Repeat("0", 64) + "  hbx\n"
	for _, s := range []string{line + line, strings.Replace(line, "  ", " ", 1), strings.Replace(line, "hbx", "hbx.exe", 1)} {
		if _, err := checksum(s, "hbx"); err == nil {
			t.Fatal("invalid checksum entry accepted")
		}
	}
}

func TestEgressCLI(t *testing.T) {
	if commaList(" , ") != nil || !reflect.DeepEqual(commaList(" a , b,,"), []string{"a", "b"}) {
		t.Fatal("comma list")
	}
	path := filepath.Join(t.TempDir(), "proxy")
	secret := "https://u:synthetic@proxy.example:443/"
	if err := client.WritePrivateFile(path, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/egress/nodes":
			fmt.Fprint(w, `{"nodes":[{"node_id":"laptop"}]}`)
		case "GET /v1/sandboxes":
			fmt.Fprint(w, `[{"id":"box","revision":7}]`)
		case "POST /v1/egress/set":
			var req map[string]any
			if json.NewDecoder(r.Body).Decode(&req) != nil || req["creator"] != "laptop" || req["sandbox_id"] != "box" || req["revision"] != float64(7) {
				t.Error("migration")
			}
			fmt.Fprint(w, `{"ok":true}`)
		case "POST /v1/egress/profiles":
			var req map[string]string
			if json.NewDecoder(r.Body).Decode(&req) != nil || req["url"] != secret {
				t.Error("missing proxy")
			}
			fmt.Fprint(w, `{"id":"egp-test"}`)
		case "GET /v1/catalog":
			n := protocol.Node{ID: "n", LastSeen: time.Now(), Status: &protocol.NodeStatus{Phase: "ready", Environments: []protocol.Environment{{ID: "debian-slim-arm64", Arch: "arm64"}}}, Capabilities: []protocol.Capability{{Arch: "arm64", Runtime: "mac-vz", Available: true, NetworkIsolation: true}}}
			enc.Encode(protocol.Catalog{Nodes: []protocol.Node{n}})
		case "POST /v1/sandboxes":
			var b protocol.Sandbox
			if json.NewDecoder(r.Body).Decode(&b) != nil || b.NetworkPolicy == nil {
				t.Error("missing policy")
				return
			}
			p := b.NetworkPolicy
			want := map[string]string{"creator": "creator", "clash": "relay", "relay": "relay", "host": "host"}[b.Name]
			if string(p.EgressMode) != want || p.Validate() != nil || p.ProxyPublicWeb != (want != "host") || want == "relay" && p.EgressProfileID != "egp-test" {
				t.Error("wrong policy", p)
			}
			count.Add(1)
			enc.Encode(protocol.Operation{ID: "op-create", SandboxID: "box"})
		default:
			t.Error(r.URL)
			http.NotFound(w, r)
		}
	})
	for _, args := range []string{"egress nodes --json", "egress profile --stdin", "egress set box --creator laptop", "create creator --no-wait --egress creator --egress-node laptop", "create clash --no-wait --egress clash --egress-node managed --clash-file", "create relay --no-wait --egress relay --egress-node managed --egress-profile egp-test", "create host --no-wait --egress host"} {
		argv := strings.Fields(args)
		if strings.HasSuffix(args, "--clash-file") {
			argv = append(argv, path)
		}
		out, stderr, err := callRemoteCLI(cfg, argv, secret)
		if err != nil || strings.Contains(out+stderr, "synthetic") {
			t.Fatal(args, err)
		}
	}
	if count.Load() != 4 {
		t.Fatal(count.Load())
	}
}
