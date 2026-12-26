package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func mcpCall(name, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hybridbox_%s","arguments":%s}}`+"\n", name, args)
}

func TestMCPHelpAndValidation(t *testing.T) {
	out, stderr, err := callRemoteCLI("missing", []string{"mcp", "--help"}, "")
	if !errors.Is(err, flag.ErrHelp) || stderr != "" || !strings.Contains(out, "stdio") || !strings.Contains(out, "--project") {
		t.Fatalf("%s %s %v", out, stderr, err)
	}
	bad := []string{
		mcpCall("list_sandboxes", `{"project":"other"}`),
		mcpCall("exec", `{"sandbox_id":"sbx-a","argv":[]}`),
		mcpCall("exec", `{"sandbox_id":"sbx-a","argv":["sh",null]}`),
		mcpCall("exec", `{"sandbox_id":"sbx-a","argv":"ls"}`),
		mcpCall("delete_sandbox", `{"sandbox_id":"../other"}`),
		mcpCall("create_snapshot", `{}`),
		mcpCall("list_ports", `{"sandbox_id":null}`),
		mcpCall("create_sandbox", `{"name":"demo","node_id":"node-one","environment_id":"dev","security_tier":"s0"}`),
		mcpCall("create_sandbox", `{"name":"demo","node_id":"node-one","environment_id":"dev","trusted_lab":true}`),
		mcpCall("create_sandbox", `{"name":"demo","node_id":"node-one","environment_id":"dev","runtime":"linux-gpu"}`),
	}
	out, stderr, err = callRemoteCLI("missing", []string{"mcp"}, strings.Join(bad, ""))
	if err != nil || stderr != "" || strings.Count(out, `"code":-32602`) != len(bad) {
		t.Fatalf("%s %s %v", out, stderr, err)
	}
}

func TestMCPToolsPinnedControl(t *testing.T) {
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-HBX-Project") != "project-one" {
			t.Error("project override missing")
		}
		if r.Method == "POST" && r.URL.Path != "/v1/connections" && r.Header.Get("Idempotency-Key") == "" {
			t.Error("missing mutation key")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/sandboxes":
			b := protocol.Sandbox{ID: "sbx-one", Name: "demo", Revision: 9, Observed: "running"}
			for _, port := range []int{22, 53, 3128, 9222, 3000} {
				b.ListeningPorts = append(b.ListeningPorts, protocol.ListeningPort{Port: port, Address: "127.0.0.1"})
			}
			_ = json.NewEncoder(w).Encode([]protocol.Sandbox{b})
		case "GET /v1/nodes":
			n := protocol.Node{ID: "node-one", Owner: "project-one", OwnerKind: "project", Project: "project-one", Status: &protocol.NodeStatus{Environments: []protocol.Environment{{ID: "dev", Arch: "amd64", Image: "https://example.test/image"}}}, Capabilities: []protocol.Capability{{Runtime: "linux-firecracker", Arch: "amd64", Available: true, NetworkIsolation: true}}}
			community := n
			community.ID = "node-other"
			community.OwnerKind = "legacy_member"
			_ = json.NewEncoder(w).Encode([]protocol.Node{n, community})
		case "POST /v1/sandboxes":
			var b protocol.Sandbox
			if json.NewDecoder(r.Body).Decode(&b) != nil || b.TrustedLab || b.NodeID != "node-one" || b.Name != "demo" || b.Runtime != "linux-firecracker" || b.Environment.ID != "dev" || b.Resources.VCPU != 2 {
				t.Errorf("invalid sandbox: %+v", b)
			}
			fmt.Fprint(w, `{"id":"op-create"}`)
		case "POST /v1/sandboxes/sbx-one/actions":
			var a protocol.ActionRequest
			if json.NewDecoder(r.Body).Decode(&a) != nil || a.Action != "delete-compute" || a.ExpectedRevision != 9 {
				t.Errorf("wrong action: %+v", a)
			}
			fmt.Fprint(w, `{"id":"op-delete"}`)
		case "POST /v1/sandboxes/sbx-one/snapshots":
			var s protocol.SnapshotCreateRequest
			if json.NewDecoder(r.Body).Decode(&s) != nil || s.Name != "backup" {
				t.Error("wrong snapshot")
			}
			fmt.Fprint(w, `{"snapshot_id":"snap-one"}`)
		case "POST /v1/connections":
			var req protocol.ConnectionRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.SandboxID != "sbx-one" || req.Action != "exec" || req.SourcePeerKey == "" {
				t.Error("wrong connection")
			}
			http.Error(w, `{"code":"denied"}`, 403)
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	cfg, err := client.Load(config)
	if err != nil {
		t.Fatal(err)
	}
	url, ca := cfg.URL, cfg.CAFile
	cfg.URL, cfg.CAFile = "https://invalid.example", "missing"
	if err := client.Save(config, cfg); err != nil {
		t.Fatal(err)
	}
	input := `{"jsonrpc":"2.0","id":0,"method":"tools/list"}` + "\n" +
		mcpCall("list_sandboxes", `{}`) +
		mcpCall("create_sandbox", `{"name":"demo","node_id":"node-one","environment_id":"dev"}`) +
		mcpCall("create_snapshot", `{"sandbox_id":"sbx-one","name":"backup"}`) +
		mcpCall("list_ports", `{"sandbox_id":"sbx-one"}`) +
		mcpCall("delete_sandbox", `{"sandbox_id":"sbx-one"}`) +
		mcpCall("create_sandbox", `{"name":"demo","node_id":"node-other","environment_id":"dev"}`) +
		mcpCall("exec", `{"sandbox_id":"sbx-one","argv":["pwd"]}`)
	out, stderr, err := callRemoteCLI(config, []string{"--url", url, "--ca", ca, "mcp", "--project", "project-one"}, input)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{`"default":"s1"`, "running", "op-create", "snap-one", "hbx port-forward sbx-one 0:3000", "op-delete", "project-owned", "403"}
	if err != nil || stderr != "" || len(lines) != len(want) || strings.Count(lines[0], `"name":"hybridbox_`) != 6 || strings.Contains(out, "fixture-user") {
		t.Fatalf("%s %s %v", out, stderr, err)
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) || !strings.Contains(line, want[i]) || strings.Contains(line, `"isError":true`) != (i >= 6) {
			t.Errorf("line %d: %s", i, line)
		}
	}
	for _, port := range []string{"22", "53", "3128", "9222"} {
		if strings.Contains(lines[4], `"port\":`+port) || strings.Contains(lines[1], "listening_ports") {
			t.Errorf("blocked port %s", port)
		}
	}
}

type mockGuest struct{ address string }

func (g *mockGuest) PeerKey() string        { return "peer" }
func (g *mockGuest) SetAddress(addr string) { g.address = addr }
func (g *mockGuest) Exec(ctx context.Context, grant protocol.SignedGrant, req protocol.ExecRequest) (protocol.ExecResult, error) {
	if g.address != "guest" || strings.Join(req.Argv, ",") != "echo,a b" || req.TimeoutSeconds != 240 {
		return protocol.ExecResult{}, errors.New("wrong request")
	}
	return protocol.ExecResult{State: "completed", Stdout: []byte("ok\n"), Stderr: []byte("err"), ExitCode: 7}, nil
}
func TestMCPExecText(t *testing.T) {
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"address":"guest"}`) })
	c, _, err := (&app{config: config}).open()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	args := toolArgs{Sandbox: "sbx-one", Argv: []string{"echo", "a b"}}
	out, err := args.exec(context.Background(), c, &mockGuest{})
	b, _ := json.Marshal(out)
	if err != nil || string(b) != `{"exit_code":7,"stderr":"err","stdout":"ok\n"}` {
		t.Fatalf("%s %v", b, err)
	}
}

func TestMCPImplicitConfigOnlyUsesHome(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HBX_CONFIG", "")
	cfgPath := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("contacted the checkout's control URL")
		fmt.Fprint(w, "[]")
	})
	cfg, err := client.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	call := func() string {
		var out, stderr strings.Builder
		err := run(context.Background(), []string{"mcp"}, strings.NewReader(mcpCall("list_sandboxes", "{}")), &out, &stderr)
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("run: %v, stderr %s", err, stderr.String())
		}
		return out.String()
	}
	for _, dir := range []string{".sbx", ".hbx"} {
		if err := client.Save(filepath.Join(cwd, dir, "client.json"), cfg); err != nil {
			t.Fatal(err)
		}
		if out := call(); !strings.Contains(out, "cannot load private client configuration") {
			t.Fatalf("unexpected output with %s in cwd: %s", dir, out)
		}
	}
	// Legacy home logins still work. A current login takes precedence.
	for _, dir := range []string{".sbx", ".hbx"} {
		path := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `[{"id":"sbx-one","name":"home%s"}]`, dir)
		})
		user, err := client.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Save(filepath.Join(home, dir, "client.json"), user); err != nil {
			t.Fatal(err)
		}
		if out := call(); !strings.Contains(out, "home"+dir) {
			t.Fatalf("expected home %s: %s", dir, out)
		}
	}
}

func TestMCPRejectsMissingOrRelativeHome(t *testing.T) {
	t.Setenv("HBX_CONFIG", "")
	for _, home := range []string{"", "."} {
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		err := run(context.Background(), []string{"mcp"}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "home directory") {
			t.Fatalf("home %q: %v", home, err)
		}
		if _, _, err := callRemoteCLI("explicit", []string{"mcp"}, ""); err != nil {
			t.Fatalf("explicit config: %v", err)
		}
	}
}

func TestMCPFlagScopeAndProject(t *testing.T) {
	for _, flag := range []string{"--url=", "--ca=", "--project=", "--project=valid"} {
		if _, _, err := callRemoteCLI("unused", []string{flag, "version"}, ""); err == nil || !strings.Contains(err.Error(), "only to mcp") {
			t.Fatalf("global %s: %v", flag, err)
		}
	}
	for _, args := range [][]string{{"--project", "../other", "mcp"}, {"mcp", "--project", "invalid project"}} {
		if out, _, err := callRemoteCLI("unused", args, ""); err == nil || !strings.Contains(err.Error(), "invalid --project") || out != "" {
			t.Fatalf("%v: %v, %s", args, err, out)
		}
	}
}
