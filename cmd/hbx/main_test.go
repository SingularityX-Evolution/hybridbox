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

func TestHelpListsClientCommandsOnly(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"help"}, strings.NewReader(""), &out, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"version", "login", "nodes | list", "catalog", "operations", "create NAME", "--cpu N", "--memory MIB", "--disk GIB", "start|stop|force-stop|delete", "resize NAME", "members", "share list", "share set", "share revoke", "revoke --kind", "remote templates|list|get|create|start|stop|suspend|resume|delete|operations|exec", "exec NAME -- ARGV", "connect NAME SERVICE", "terminal NAME"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help is missing %q", want)
		}
	}
	for _, server := range []string{"control serve", "dev-idp serve", "node join", "node enrollment"} {
		if strings.Contains(out.String(), server) {
			t.Errorf("help advertises server command %q", server)
		}
	}
}

func TestServerAndNodeCommandsAreRejectedExplicitly(t *testing.T) {
	for _, command := range []string{"control", "dev-idp", "node", "agent", "doctor"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{command, "serve"}, strings.NewReader(""), &out, &out)
		ex, ok := err.(*exitError)
		if !ok || ex.code != 2 || !strings.Contains(ex.message, "use sbx") {
			t.Errorf("%s: expected structured exit 2, got %v", command, err)
		}
	}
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
			_ = json.NewEncoder(w).Encode([]protocol.Node{{ID: "node-one", Name: "studio"}})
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
	out, _, err := callRemoteCLI(config, []string{"--json", "create", "research", "--node", "studio", "--runtime", "mac-vz", "--environment", env, "--cpu", "4", "--memory", "8192", "--disk", "64", "--idempotency-key", "stable-create-key"}, "")
	if err != nil || !strings.Contains(out, `"id":"op-create"`) {
		t.Fatalf("out=%s err=%v", out, err)
	}
	if created.Name != "research" || created.NodeID != "node-one" || created.Runtime != "mac-vz" || created.Environment.ID != "ubuntu" || created.Resources.VCPU != 4 || created.Resources.MemoryMiB != 8192 || created.Resources.DiskGiB != 64 || idem != "stable-create-key" {
		t.Fatalf("create request mismatch: %+v key=%q", created, idem)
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
		{[]string{"stop", "research"}, "stop", nil},
		{[]string{"force-stop", "research"}, "force-stop", nil},
		{[]string{"delete", "research"}, "delete-compute", nil},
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
// enforces the same list before building each hbx artifact.
var forbiddenClientDeps = []string{
	"github.com/SingularityX-Evolution/hybridbox/internal/control",
	"github.com/SingularityX-Evolution/hybridbox/internal/agent",
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime",
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding",
	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage",
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp",
	"github.com/SingularityX-Evolution/hybridbox/internal/websso",
}

// hbxTargets are every platform scripts/build.sh ships hbx for. Windows also
// forbids internal/guest: internal/transport/link.go (node-only LinkManager)
// is excluded there by build tag, while darwin/linux still carry that unused
// transitive dependency until M1 moves LinkManager into a node package.
var hbxTargets = []struct {
	goos, goarch string
	extra        []string
}{
	{"darwin", "arm64", nil},
	{"linux", "amd64", nil},
	{"linux", "arm64", nil},
	{"windows", "amd64", []string{"github.com/SingularityX-Evolution/hybridbox/internal/guest"}},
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
			cmd := exec.Command(goTool, "list", "-mod=readonly", "-deps", "-f", "{{.ImportPath}}", ".")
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
			for _, required := range []string{"github.com/SingularityX-Evolution/hybridbox/cmd/hbx", "github.com/SingularityX-Evolution/hybridbox/internal/client", "github.com/SingularityX-Evolution/hybridbox/internal/transport", "github.com/SingularityX-Evolution/hybridbox/internal/protocol", "runtime"} {
				if !deps[required] {
					t.Fatalf("dependency listing incomplete: missing %s", required)
				}
			}
			for _, forbidden := range append(append([]string(nil), forbiddenClientDeps...), target.extra...) {
				for dep := range deps {
					if dep == forbidden || strings.HasPrefix(dep, forbidden+"/") {
						t.Errorf("hbx links forbidden package %s", dep)
					}
				}
			}
		})
	}
}
