package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func remoteCLIConfig(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-user" || r.Header.Get("X-API-Key") != "" {
			t.Error("CLI must send only hybridbox identity, never provider credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "client.json")
	if err := client.Save(path, client.Config{URL: server.URL, CAFile: ca, Token: "fixture-user"}); err != nil {
		t.Fatal(err)
	}
	return path
}

func callRemoteCLI(config string, args []string, input string) (string, string, error) {
	var out, errout bytes.Buffer
	err := run(context.Background(), append([]string{"--config", config}, args...), strings.NewReader(input), &out, &errout)
	return out.String(), errout.String(), err
}

func TestRemoteCreateReplayUsesSameRequest(t *testing.T) {
	var requests []protocol.RemoteCreateRequest
	var keys []string
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/remote/sandboxes" {
			t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
		}
		var req protocol.RemoteCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		requests = append(requests, req)
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(protocol.RemoteOperation{ID: "rop-create", SandboxID: "remote-one", Action: "create", State: "pending"})
	})
	args := []string{"--json", "remote", "create", "research", "--template", "universal", "--cpu", "4", "--memory", "8192", "--auto-suspend", "15m", "--idempotency-key", "stable-create-request"}
	for range 2 {
		out, stderr, err := callRemoteCLI(config, args, "")
		if err != nil || !strings.Contains(out, `"id":"rop-create"`) || !strings.Contains(stderr, "Idempotency-Key: stable-create-request") {
			t.Fatalf("out=%s stderr=%s err=%v", out, stderr, err)
		}
	}
	if len(requests) != 2 || !reflect.DeepEqual(requests[0], requests[1]) || keys[0] != keys[1] || requests[0].Name != "research" || requests[0].TemplateID != "universal" || requests[0].VCPU != 4 || requests[0].MemoryMiB != 8192 || *requests[0].AutoSuspendAfterSeconds != 900 {
		t.Fatalf("request replay changed: %+v %v", requests, keys)
	}
}

func TestRemoteDeleteRequiresLocalIDConfirmation(t *testing.T) {
	var actions int
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/remote/sandboxes":
			_ = json.NewEncoder(w).Encode([]protocol.RemoteSandbox{{ID: "remote-one", Name: "research", MachineID: "m_provider"}})
		case "/v1/remote/sandboxes/remote-one/actions":
			actions++
			var req protocol.RemoteActionRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Action != "delete" || req.ConfirmDelete != "remote-one" || r.Header.Get("Idempotency-Key") != "stable-delete-key" {
				t.Errorf("invalid delete: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(protocol.RemoteOperation{ID: "rop-delete", State: "succeeded"})
		default:
			t.Errorf("unexpected provider/raw ID route: %s", r.URL.Path)
		}
	})
	for _, confirmation := range []string{"", "m_provider", "research"} {
		args := []string{"remote", "delete", "research"}
		if confirmation != "" {
			args = append(args, "--confirm-delete", confirmation)
		}
		_, _, err := callRemoteCLI(config, args, "")
		if err == nil || !strings.Contains(err.Error(), "AND all disks") {
			t.Fatalf("missing deletion confirmation: %v", err)
		}
	}
	if actions != 0 {
		t.Fatal("unconfirmed delete reached control")
	}
	_, _, err := callRemoteCLI(config, []string{"remote", "delete", "research", "--confirm-delete", "remote-one", "--idempotency-key", "stable-delete-key"}, "")
	if err != nil || actions != 1 {
		t.Fatalf("confirmed delete failed: actions=%d err=%v", actions, err)
	}
	_, _, err = callRemoteCLI(config, []string{"remote", "get", "m_provider"}, "")
	if err == nil {
		t.Fatal("raw provider ID accepted as local sandbox")
	}
}

func TestRemoteExecPreservesArgvAndExitStatusWithoutRetries(t *testing.T) {
	var executions int
	state := "completed"
	failHTTP := false
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/remote/sandboxes" {
			_ = json.NewEncoder(w).Encode([]protocol.RemoteSandbox{{ID: "remote-one", Name: "research"}})
			return
		}
		if r.URL.Path != "/v1/remote/sandboxes/remote-one/exec" || r.Method != "POST" {
			t.Errorf("unexpected execution path %s %s", r.Method, r.URL.Path)
		}
		executions++
		var req protocol.ExecRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !reflect.DeepEqual(req.Argv, []string{"printf", "%s", "$UNEXPANDED", "--literal"}) || string(req.Stdin) != "input\n" || req.Env["X"] != "a=b" || req.Cwd != "/data/home" || req.TimeoutSeconds != 7 || req.PTY || r.Header.Get("Idempotency-Key") != "" {
			t.Errorf("execution contract changed: %+v", req)
		}
		if failHTTP {
			w.WriteHeader(502)
			_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "provider_unavailable", Message: "unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.RemoteExecResult{ExecResult: protocol.ExecResult{State: state, Stdout: []byte("output\n"), Stderr: []byte("error\n"), ExitCode: 7}})
	})
	args := []string{"remote", "exec", "research", "--stdin", "--cwd", "/data/home", "--timeout", "7s", "--env", "X=a=b", "--", "printf", "%s", "$UNEXPANDED", "--literal"}
	out, stderr, err := callRemoteCLI(config, args, "input\n")
	var ex *exitError
	if !errors.As(err, &ex) || ex.code != 7 || out != "output\n" || stderr != "error\n" || executions != 1 {
		t.Fatalf("exit/output contract: %q %q %v calls=%d", out, stderr, err, executions)
	}
	state = "unknown"
	_, _, err = callRemoteCLI(config, args, "input\n")
	if err == nil || !strings.Contains(err.Error(), "do not automatically retry") || executions != 2 {
		t.Fatalf("unknown execution was retried or hidden: %v calls=%d", err, executions)
	}
	failHTTP = true
	_, _, err = callRemoteCLI(config, args, "input\n")
	if err == nil || !strings.Contains(err.Error(), "do not automatically retry") || executions != 3 {
		t.Fatalf("failed request was retried or hidden: %v calls=%d", err, executions)
	}
}

func TestRemoteWaitStopsOnUnknownAndContextDeadline(t *testing.T) {
	var reads atomic.Int32
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.URL.Path != "/v1/remote/operations/rop-one" || r.Method != "GET" {
			t.Errorf("unexpected poll %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(protocol.RemoteOperation{ID: "rop-one", State: "unknown"})
	})
	out, _, err := callRemoteCLI(config, []string{"--json", "remote", "operations", "rop-one", "--wait"}, "")
	if err == nil || !strings.Contains(err.Error(), "same idempotency key") || reads.Load() != 1 || !strings.Contains(out, `"state":"unknown"`) {
		t.Fatalf("unknown poll handling: out=%s err=%v reads=%d", out, err, reads.Load())
	}
	cfg, _ := client.Load(config)
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var output bytes.Buffer
	a := app{out: &output, json: true}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = a.finishRemoteOperation(ctx, c, protocol.RemoteOperation{ID: "rop-one", State: "pending"}, true)
	if !errors.Is(err, context.DeadlineExceeded) || reads.Load() != 1 || !strings.Contains(output.String(), `"state":"pending"`) {
		t.Fatalf("wait ignored deadline: %v reads=%d", err, reads.Load())
	}
}

func TestRemoteInputValidationBeforeNetwork(t *testing.T) {
	for _, args := range [][]string{
		{"remote", "exec", "one", "echo"},
		{"remote", "exec", "one", "--timeout", "21s", "--", "echo"},
		{"remote", "exec", "one", "--timeout", "1.5s", "--", "echo"},
		{"remote", "exec", "one", "--pty", "--", "echo"},
		{"remote", "exec", "one", "--env", "=value", "--", "echo"},
		{"remote", "operations", "op_provider"},
		{"remote", "operations", "../identity"},
		{"remote", "templates", "--wait"},
		{"remote", "create", "bad/name"},
	} {
		_, _, err := callRemoteCLI("/no/client/config", args, "")
		if err == nil || strings.Contains(err.Error(), "/no/client/config") {
			t.Fatalf("input was not rejected before client setup: %v: %v", args, err)
		}
	}
}

func TestRemoteProviderConfigurationIsExplicitAndServerOnly(t *testing.T) {
	var cfg control.Config
	if err := configureRemoteProvider(&cfg, ""); err != nil || cfg.RemoteProvider != "" {
		t.Fatal("provider implicitly enabled")
	}
	if err := configureRemoteProvider(&cfg, "mock"); err == nil || cfg.RemoteProvider != "" {
		t.Fatal("unknown provider accepted")
	}
	cfg.RemoteFactories = map[string]control.RemoteProviderFactory{
		"mock": func(control.Config) (control.RemoteProvider, error) {
			t.Fatal("configuration must not start the provider")
			return nil, nil
		},
	}
	if err := configureRemoteProvider(&cfg, "mock"); err != nil || cfg.RemoteProvider != "mock" {
		t.Fatalf("registered provider not selected: %v", err)
	}
	_, _, err := callRemoteCLI("/no/config", []string{"control", "backup", "--remote-provider", "mock"}, "")
	if err == nil || !strings.Contains(err.Error(), "only valid for control serve") {
		t.Fatalf("provider flag accepted outside serve: %v", err)
	}
}
