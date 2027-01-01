package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestFlagsAfterNamesAndExecBoundary(t *testing.T) {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	node := fs.String("node", "", "")
	wait := fs.Bool("wait", false, "")
	if e := parse(fs, []string{"research", "--node", "studio", "--wait"}); e != nil {
		t.Fatal(e)
	}
	if *node != "studio" || !*wait || fs.Arg(0) != "research" {
		t.Fatal("positional flags not preserved")
	}
	var out bytes.Buffer
	if e := run(context.Background(), []string{"exec", "research", "echo", "hello"}, strings.NewReader(""), &out, &out); e == nil {
		t.Fatal("exec without explicit boundary accepted")
	}
	if e := run(context.Background(), []string{"login", "--url", "https://localhost", "--ca", "missing", "--issuer", "https://accounts.example", "--dev", "--subject", "alice"}, strings.NewReader(""), &out, &out); e == nil {
		t.Fatal("fixture login allowed remote issuer")
	}
	if e := run(context.Background(), []string{"login", "--url", "https://localhost"}, strings.NewReader(""), &out, &out); e == nil || !strings.Contains(e.Error(), "--issuer") {
		t.Fatalf("incomplete login accepted: %v", e)
	}
}

func TestVersionReportsPlatform(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, strings.NewReader(""), &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "hbx "+version+" "+runtime.GOOS+"/"+runtime.GOARCH+" ") {
		t.Fatalf("unexpected version line %q", out.String())
	}
	out.Reset()
	if err := run(context.Background(), []string{"--json", "version"}, strings.NewReader(""), &out, &out); err != nil {
		t.Fatal(err)
	}
	var v buildInfo
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Version != version || v.OS != runtime.GOOS || v.Arch != runtime.GOARCH || v.GoVersion != runtime.Version() {
		t.Fatalf("unexpected JSON version %q: %v", out.String(), err)
	}
	if err := run(context.Background(), []string{"version", "extra"}, strings.NewReader(""), &out, &out); err == nil {
		t.Fatal("version accepted positional arguments")
	}
}

func TestVersionFlag(t *testing.T) {
	for _, flagName := range []string{"--version", "-version"} {
		var out, errout bytes.Buffer
		if err := run(context.Background(), []string{flagName}, strings.NewReader(""), &out, &errout); err != nil {
			t.Fatalf("%s: %v (stderr %q)", flagName, err, errout.String())
		}
		if !strings.HasPrefix(out.String(), "hbx "+version+" "+runtime.GOOS+"/"+runtime.GOARCH+" ") || errout.Len() != 0 {
			t.Fatalf("%s: unexpected output %q stderr %q", flagName, out.String(), errout.String())
		}
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"--json", "--version"}, strings.NewReader(""), &out, &out); err != nil {
		t.Fatal(err)
	}
	var v buildInfo
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Version != version || v.OS != runtime.GOOS {
		t.Fatalf("unexpected JSON --version %q: %v", out.String(), err)
	}
	if err := run(context.Background(), []string{"--version", "list"}, strings.NewReader(""), &out, &out); err == nil {
		t.Fatal("--version combined with a command was accepted")
	}
}

func TestHelpListsClientCommands(t *testing.T) {
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &stderr); err != nil || stderr.Len() != 0 {
		t.Fatalf("help: %v, stderr %q", err, stderr.String())
	}
	for _, want := range []string{"Developer / Sandbox", "Creator Egress", "version", "daemon", "usage", "metering", "login", "nodes | list", "catalog", "operations", "create [NAME]", "--cpu N", "--memory MIB", "--disk GIB", "start|stop|force-stop|delete", "resize NAME", "members", "share list", "share set", "share revoke", "revoke --kind", "remote templates|list|get|create|start|stop|suspend|resume|delete|operations|exec", "exec NAME -- ARGV", "mcp ", "port-forward NAME", "connect NAME SERVICE", "terminal NAME"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help is missing %q", want)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"bogus"}, strings.NewReader(""), &out, &out); err == nil || !strings.Contains(err.Error(), "hbx help") {
		t.Fatalf("unknown command not reported: %v", err)
	}
}

func TestConfigEnvironmentOverrideAndFlagPrecedence(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "from-env.json")
	t.Setenv("HBX_CONFIG", missing)
	var out bytes.Buffer
	err := run(context.Background(), []string{"nodes"}, strings.NewReader(""), &out, &out)
	if err == nil || !strings.Contains(err.Error(), "from-env.json") {
		t.Fatalf("HBX_CONFIG not honoured: %v", err)
	}
	flagPath := filepath.Join(t.TempDir(), "from-flag.json")
	err = run(context.Background(), []string{"--config", flagPath, "nodes"}, strings.NewReader(""), &out, &out)
	if err == nil || !strings.Contains(err.Error(), "from-flag.json") {
		t.Fatalf("--config did not take precedence: %v", err)
	}
}

func TestCreateSendsRequestedResources(t *testing.T) {
	var created protocol.Sandbox
	var idem string
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/nodes":
			_ = json.NewEncoder(w).Encode([]protocol.Node{
				{ID: "node-one", Name: "studio", Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", BDS: true, Available: true, NetworkIsolation: true}}},
				{ID: "node-two", Name: "linux", Capabilities: []protocol.Capability{{Runtime: "linux-firecracker", Arch: "arm64", BDS: true, Available: true, NetworkIsolation: true}}},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
			if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
				t.Error(err)
			}
			idem = r.Header.Get("Idempotency-Key")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-create", SandboxID: "sbx-one", Action: "create", State: "pending"})
		default:
			t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	env := filepath.Join(t.TempDir(), "env.json")
	if err := os.WriteFile(env, []byte(`{"id":"ubuntu","arch":"arm64","image":"img","image_sha256":"abc"}`), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, err := callRemoteCLI(config, []string{"--json", "create", "--egress", "offline", "--no-wait", "research", "--node", "studio", "--runtime", "mac-vz", "--environment", env, "--cpu", "4", "--memory", "8192", "--disk", "64", "--toolchains", "--idempotency-key", "stable-create-key"}, "")
	if err != nil || !strings.Contains(out, `"id":"op-create"`) {
		t.Fatalf("out=%s err=%v", out, err)
	}
	if created.Name != "research" || created.NodeID != "node-one" || created.Runtime != "mac-vz" || created.Environment.ID != "ubuntu" || created.Resources.VCPU != 4 || created.Resources.MemoryMiB != 8192 || created.Resources.DiskGiB != 64 || !created.Toolchains || idem != "stable-create-key" {
		t.Fatalf("create request mismatch: %+v key=%q", created, idem)
	}
	args := []string{"create", "research", "--egress", "offline", "--no-wait", "--node", "node-one", "--environment", env, "--volume", "vol-data"}
	if _, _, err = callRemoteCLI(config, args, ""); err != nil || created.VolumeID != "vol-data" || created.Runtime != "mac-vz" {
		t.Fatalf("volume create: %+v %v", created, err)
	}
	args[6] = "node-two"
	if _, _, err = callRemoteCLI(config, args, ""); err != nil || created.VolumeID != "vol-data" || created.Runtime != "linux-firecracker" {
		t.Fatalf("Linux volume create: %+v %v", created, err)
	}
	for _, extra := range [][]string{{"--volume", "vol-two"}, {"--runtime", "linux-gpu"}} {
		if _, _, err = callRemoteCLI(config, append(args, extra...), ""); err == nil {
			t.Fatal("invalid volume attachment accepted")
		}
	}
	args[len(args)-1] = "../vol-data"
	if _, _, err = callRemoteCLI(config, args, ""); err == nil {
		t.Fatal("malformed volume accepted")
	}
	if _, _, err = callRemoteCLI(config, []string{"create", "research", "--node", "studio"}, ""); err == nil {
		t.Fatal("create without runtime and environment accepted")
	}
}

func TestLifecycleActionsUseObservedRevision(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		action string
		resize *protocol.VMSizing
	}{
		{[]string{"stop", "--no-wait", "research"}, "stop", nil},
		{[]string{"force-stop", "research"}, "force-stop", nil},
		{[]string{"delete", "--yes", "--no-wait", "research"}, "delete-compute", nil},
		{[]string{"resize", "research", "--cpu", "6", "--memory", "12288"}, "resize", &protocol.VMSizing{VCPU: 6, MemoryMiB: 12288}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var got protocol.ActionRequest
			config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && r.URL.Path == "/v1/sandboxes":
					_ = json.NewEncoder(w).Encode([]protocol.Sandbox{{ID: "sbx-one", Name: "research", Runtime: "mac-vz", Revision: 7}})
				case r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sbx-one/actions":
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					w.WriteHeader(http.StatusAccepted)
					_ = json.NewEncoder(w).Encode(protocol.Operation{ID: "op-action", SandboxID: "sbx-one", Action: got.Action, State: "pending"})
				default:
					t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			})
			if _, _, err := callRemoteCLI(config, append([]string{"--json"}, tc.args...), ""); err != nil {
				t.Fatal(err)
			}
			if got.Action != tc.action || got.ExpectedRevision != 7 || (tc.resize == nil) != (got.Resize == nil) || (tc.resize != nil && *tc.resize != *got.Resize) {
				t.Fatalf("action request mismatch: %+v", got)
			}
		})
	}
}

func TestListCommandsReadAuthorizedDirectory(t *testing.T) {
	for _, tc := range []struct {
		command, path string
	}{{"nodes", "/v1/nodes"}, {"list", "/v1/sandboxes"}, {"catalog", "/v1/catalog"}, {"operations", "/v1/operations"}} {
		t.Run(tc.command, func(t *testing.T) {
			seen := ""
			config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				seen = r.Method + " " + r.URL.Path
				if tc.command == "catalog" {
					_, _ = w.Write([]byte(`{}`))
					return
				}
				_, _ = w.Write([]byte(`[]`))
			})
			if _, _, err := callRemoteCLI(config, []string{"--json", tc.command}, ""); err != nil {
				t.Fatal(err)
			}
			if seen != "GET "+tc.path {
				t.Fatalf("unexpected route %q", seen)
			}
		})
	}
}

func TestConnectAndExecRejectUnsafeInputBeforeNetwork(t *testing.T) {
	// A missing configuration proves validation happens before any control
	// request or transport identity is created.
	const missing = "/no/hbx/client.json"
	for _, args := range [][]string{
		{"connect", "research"},
		{"connect", "research", "web", "--listen", "0.0.0.0:0"},
		{"connect", "research", "web", "--listen", "localhost:8080"},
		{"connect", "research", "web", "--listen", "192.168.1.2:8080"},
		{"exec", "research", "--timeout", "10m", "--", "true"},
		{"exec", "research", "--"},
	} {
		_, _, err := callRemoteCLI(missing, args, "")
		if err == nil || strings.Contains(err.Error(), missing) {
			t.Errorf("%v: input not rejected before client setup: %v", args, err)
		}
	}
	if err := requireLoopbackListen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := requireLoopbackListen("[::1]:8080"); err != nil {
		t.Fatal(err)
	}
}

// forbiddenClientDeps are server, node-host and POSIX-only packages that the
// lightweight client must never link on any platform. scripts/build.sh
// checks the same boundary before packaging each target.
var forbiddenClientDeps = []string{
	"modernc.org/sqlite",
	"github.com/jackc/pgx",
	"github.com/firecracker-microvm/firecracker-go-sdk",
	"github.com/SingularityX-Evolution/hybridbox/internal/bds",
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot",
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool",
	"github.com/SingularityX-Evolution/hybridbox/internal/guest",
	"github.com/SingularityX-Evolution/hybridbox/internal/control",
	"github.com/SingularityX-Evolution/hybridbox/internal/agent",
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime",
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding",
	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage",
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp",
	"github.com/SingularityX-Evolution/hybridbox/internal/websso",
}

var hbxTargets = []struct{ goos, goarch string }{
	{"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"},
}

func TestDependencyPurity(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go tool is required to verify hbx dependency purity: %v", err)
	}
	for _, target := range hbxTargets {
		t.Run(target.goos+"_"+target.goarch, func(t *testing.T) {
			// No -e: any package or module resolution error fails the gate
			// instead of producing a silently truncated dependency list.
			args := []string{"list", "-mod=readonly"}
			if target.goos != "windows" {
				args = append(args, "-tags", "hbx_client_only")
			}
			cmd := exec.Command(goTool, append(args, "-deps", "./cmd/hbx")...)
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			raw, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list failed: %v\n%s", err, stderr.String())
			}
			deps := map[string]bool{}
			for _, line := range strings.Split(string(raw), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					deps[line] = true
				}
			}
			for _, required := range []string{"github.com/SingularityX-Evolution/hybridbox/cmd/hbx", "github.com/SingularityX-Evolution/hybridbox/internal/egress", "github.com/SingularityX-Evolution/hybridbox/internal/client", "github.com/SingularityX-Evolution/hybridbox/internal/transport", "github.com/SingularityX-Evolution/hybridbox/internal/protocol", "github.com/SingularityX-Evolution/hybridbox/internal/mcp", "runtime"} {
				if !deps[required] {
					t.Fatalf("dependency listing incomplete: missing %s", required)
				}
			}
			for _, forbidden := range forbiddenClientDeps {
				for dep := range deps {
					if dep == forbidden || strings.HasPrefix(dep, forbidden+"/") {
						t.Errorf("hbx links forbidden package %s", dep)
					}
				}
			}
		})
	}
}

func TestImplicitConfigReadsLegacyOnlyWhenCurrentIsAbsent(t *testing.T) {
	// Never fall back to the developer's logged-in control plane.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	t.Setenv("HBX_CONFIG", "")
	nodes := func(args ...string) error {
		var out bytes.Buffer
		return run(t.Context(), append(args, "nodes"), strings.NewReader(""), &out, &out)
	}
	if err := nodes(); err == nil || !strings.Contains(filepath.ToSlash(err.Error()), ".hbx/client.json") {
		t.Fatalf("new default: %v", err)
	}
	legacy := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) })
	if err := os.Mkdir(".sbx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(legacy, ".sbx/client.json"); err != nil {
		t.Fatal(err)
	}
	if err := nodes(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(".hbx"); !os.IsNotExist(err) {
		t.Fatal("read migrated legacy state")
	}
	if err := nodes("--config", ".hbx/client.json"); err == nil {
		t.Fatal("explicit path fell back")
	}
	t.Setenv("HBX_CONFIG", ".hbx/client.json")
	if err := nodes(); err == nil {
		t.Fatal("explicit environment fell back")
	}
	t.Setenv("HBX_CONFIG", "")
	if err := os.Mkdir(".hbx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultConfig, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := nodes(); err == nil {
		t.Fatal("invalid new configuration was bypassed")
	}
}

func TestNodesSandboxesAndMeteringRendering(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("nodes_empty_single_multi_and_json", func(t *testing.T) {
		var out, errout bytes.Buffer
		a := app{out: &out, errout: &errout}
		if err := a.print([]protocol.Node(nil)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "No nodes registered") || strings.Contains(out.String(), "ID") {
			t.Fatalf("unexpected empty nodes text: %q", out.String())
		}

		out.Reset()
		a.json = true
		if err := a.print([]protocol.Node(nil)); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "[]" || errout.Len() != 0 {
			t.Fatalf("expected [] for nil nodes JSON, got %q stderr=%q", out.String(), errout.String())
		}

		nodes := []protocol.Node{
			{ID: "n1", Name: "short", LastSeen: now},
			{ID: "node-much-longer-id", Name: "primary-studio-host", Revoked: true, LastSeen: now},
		}
		out.Reset()
		a.json = false
		if err := a.print(nodes[:1]); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
		if len(lines) != 2 || !strings.Contains(lines[1], "online") {
			t.Fatalf("unexpected single node table: %q", out.String())
		}

		out.Reset()
		if err := a.print(nodes); err != nil {
			t.Fatal(err)
		}
		lines = strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected header + 2 rows, got %d: %q", len(lines), out.String())
		}
		if strings.Index(lines[0], "NAME") != strings.Index(lines[1], "short") ||
			strings.Index(lines[0], "NAME") != strings.Index(lines[2], "primary-studio-host") {
			t.Fatalf("misaligned NAME column in nodes table:\n%s", out.String())
		}

		out.Reset()
		a.json = true
		if err := a.print(nodes); err != nil {
			t.Fatal(err)
		}
		var decoded []protocol.Node
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || len(decoded) != 2 {
			t.Fatalf("invalid nodes JSON: err=%v out=%q", err, out.String())
		}
	})

	t.Run("sandboxes_empty_single_multi_and_json", func(t *testing.T) {
		var out bytes.Buffer
		a := app{out: &out, errout: &bytes.Buffer{}}
		if err := a.print([]protocol.Sandbox(nil)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "No sandboxes found") {
			t.Fatalf("unexpected empty sandboxes text: %q", out.String())
		}

		out.Reset()
		a.json = true
		if err := a.print([]protocol.Sandbox(nil)); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "[]" {
			t.Fatalf("expected [] for nil sandboxes JSON, got %q", out.String())
		}

		sandboxes := []protocol.Sandbox{
			{ID: "sbx-1", Name: "dev", NodeID: "n1", Runtime: "mac-vz", Observed: "running", Readiness: "ready"},
			{ID: "sbx-longer-id", Name: "prod-worker", NodeID: "node-2", Runtime: "linux-firecracker", Observed: "stopped", Readiness: ""},
		}
		out.Reset()
		a.json = false
		if err := a.print(sandboxes[:1]); err != nil {
			t.Fatal(err)
		}
		if lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n"); len(lines) != 2 {
			t.Fatalf("unexpected single sandbox table: %q", out.String())
		}

		out.Reset()
		if err := a.print(sandboxes); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected header + 2 rows, got %d", len(lines))
		}
		if strings.Index(lines[0], "NODE") != strings.Index(lines[1], "n1") ||
			strings.Index(lines[0], "NODE") != strings.Index(lines[2], "node-2") {
			t.Fatalf("misaligned NODE column in sandboxes table:\n%s", out.String())
		}

		out.Reset()
		a.json = true
		if err := a.print(sandboxes); err != nil {
			t.Fatal(err)
		}
		var decoded []protocol.Sandbox
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || len(decoded) != 2 {
			t.Fatalf("invalid sandboxes JSON: err=%v out=%q", err, out.String())
		}
	})

	t.Run("metering_ledger_and_summary_empty_single_multi_and_json", func(t *testing.T) {
		var out bytes.Buffer
		a := app{out: &out, errout: &bytes.Buffer{}}
		if err := a.printMeteringLedger(nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "No metering ledger entries") {
			t.Fatalf("unexpected empty ledger text: %q", out.String())
		}

		out.Reset()
		a.json = true
		if err := a.print([]protocol.MeteringLedgerEntry(nil)); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "[]" {
			t.Fatalf("expected [] for nil ledger JSON, got %q", out.String())
		}

		entries := []protocol.MeteringLedgerEntry{
			{EntryID: "e1", MetricKind: protocol.MetricVCPUSeconds, Delta: 60, SandboxID: "", Subject: "alice", Source: "tick", RecordedAt: now},
			{EntryID: "entry-long-2", MetricKind: protocol.MetricMemoryMiBSeconds, Delta: 2048, SandboxID: "sbx-alpha", Subject: "bob", Source: "window_tick", RecordedAt: now},
		}
		out.Reset()
		a.json = false
		if err := a.printMeteringLedger(entries[:1]); err != nil {
			t.Fatal(err)
		}
		if lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n"); len(lines) != 2 {
			t.Fatalf("unexpected single ledger table: %q", out.String())
		}

		out.Reset()
		if err := a.printMeteringLedger(entries); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected header + 2 rows, got %d", len(lines))
		}
		if strings.Index(lines[0], "SUBJECT") != strings.Index(lines[1], "alice") ||
			strings.Index(lines[0], "SUBJECT") != strings.Index(lines[2], "bob") {
			t.Fatalf("misaligned SUBJECT column in ledger table:\n%s", out.String())
		}

		out.Reset()
		if err := a.printMeteringSummary(protocol.MeteringSummary{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "FIELD") || !strings.Contains(out.String(), "VCPU SECONDS") {
			t.Fatalf("unexpected empty metering summary: %q", out.String())
		}
	})
}
