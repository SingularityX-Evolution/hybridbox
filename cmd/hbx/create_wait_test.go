package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
)

func callWaitCLI(config string, args []string, input string) (string, string, error) {
	var out, errout bytes.Buffer
	err := run(context.Background(), append([]string{"--config", config}, args...), bytes.NewBufferString(input), &out, &errout)
	return out.String(), errout.String(), err
}

func waitFixture(t *testing.T, operation, observed string) string {
	t.Helper()
	var polls atomic.Int32
	var saved atomic.Bool
	return remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		op := protocol.Operation{ID: "op-test", Action: "create", SandboxID: "box", State: "pending", ExpectedRevision: 1}
		switch r.URL.Path {
		case "/v1/catalog":
			n := protocol.Node{ID: "node", LastSeen: time.Now(), Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}, Status: &protocol.NodeStatus{Phase: "ready", Environments: []protocol.Environment{{ID: "debian-slim-arm64", Arch: "arm64"}}}}
			enc.Encode(protocol.Catalog{Nodes: []protocol.Node{n}})
		case "/v1/sandboxes":
			if r.Method == http.MethodPost {
				enc.Encode(op)
				return
			}
			enc.Encode([]protocol.Sandbox{{ID: "box", Name: "dev", Desired: "running", Observed: observed, Revision: 1, Reason: "boot failure"}})
		case "/v1/operations/op-test":
			op.State = operation
			switch operation {
			case "recover":
				op.State = "unknown"
				if polls.Add(1) > 1 {
					op.State = "succeeded"
				}
			case "timeout":
				w.WriteHeader(http.StatusGatewayTimeout)
				enc.Encode(protocol.APIError{Code: "timeout", Message: "deadline exceeded"})
				return
			case "failed", "error":
				op.Error = "boot failure"
			}
			enc.Encode(op)
		case "/v1/sandboxes/box/ssh/keys":
			var list protocol.SSHKeyList
			if r.Method == http.MethodPost {
				saved.Store(true)
				list.Revision = 7
			} else if saved.Load() {
				list.Revision, list.AppliedRevision = 7, 7
			}
			enc.Encode(list)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func TestCreateAndKeyWaitProgress(t *testing.T) {
	old := isTerminal
	defer func() { isTerminal = old }()
	k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	pub := string(ssh.MarshalAuthorizedKey(k))
	for _, tc := range []struct {
		name, args    string
		tty, progress bool
	}{
		{"interactive", "", true, true},
		{"pipe", "", false, false},
		{"json", "--json", true, false},
		{"quiet", "--quiet", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isTerminal = func(io.Writer) bool { return tc.tty }
			cfg := waitFixture(t, "succeeded", "running")
			for _, cmd := range []struct {
				args   string
				stages []string
			}{
				{"create dev --egress offline --wait", []string{"allocating sandbox", "starting VM / waiting for guest agent", "sandbox box ready"}},
				{"ssh key add dev --stdin --wait 2s", []string{"syncing to node", "applied revision 7"}},
				{"create dev --egress offline --no-wait", nil},
				{"ssh key add dev --stdin --wait 0", nil},
			} {
				out, stderr, err := callWaitCLI(cfg, strings.Fields(cmd.args+" "+tc.args), pub)
				if err != nil || !json.Valid([]byte(out)) {
					t.Fatalf("%s: %q %q %v", cmd.args, out, stderr, err)
				}
				if tc.progress {
					_, pipeErr, err := callRemoteCLI(cfg, strings.Fields(cmd.args), pub)
					if err != nil || pipeErr != "" {
						t.Fatalf("piped stdin: %v %s", err, pipeErr)
					}
				}
				if !tc.progress || len(cmd.stages) == 0 {
					if stderr != "" {
						t.Fatalf("progress leaked: %q", stderr)
					}
					continue
				}
				for _, stage := range cmd.stages {
					_, rest, ok := strings.Cut(stderr, stage)
					if !ok {
						t.Fatalf("%s missing from %q", stage, stderr)
					}
					stderr = rest
				}
			}
		})
	}
}

func TestCreateWaitColdStart(t *testing.T) {
	old := isTerminal
	defer func() { isTerminal = old }()
	isTerminal = func(io.Writer) bool { return true }
	for _, tc := range []struct {
		state, observed, want string
		exit                  int
	}{
		{"unknown", "starting", "still starting in background", 75},
		{"timeout", "running", "waiting for guest agent", 75},
		{"unknown", "unknown", "startup unconfirmed", 1},
		{"unknown", "failed", "boot failure", 1},
		{"failed", "starting", "boot failure", 1},
		{"error", "running", "boot failure", 1},
		{"cancelled", "running", "cancelled", 1},
	} {
		t.Run(tc.state+"-"+tc.observed, func(t *testing.T) {
			cfg := waitFixture(t, tc.state, tc.observed)
			out, stderr, err := callWaitCLI(cfg, strings.Fields("create dev --egress offline --wait --ready-timeout 250ms --json"), "")
			var detail struct {
				Error errorDetail `json:"error"`
			}
			var op protocol.Operation
			if err == nil || classify(err).Exit != tc.exit || json.Unmarshal([]byte(stderr), &detail) != nil || detail.Error.Exit != tc.exit || json.Unmarshal([]byte(out), &op) != nil || op.ID != "op-test" {
				t.Fatalf("%s %s %v", out, stderr, err)
			}
			for _, want := range []string{tc.want, "box", "hbx get dev", "hbx operations op-test"} {
				if !strings.Contains(detail.Error.Message, want) {
					t.Fatalf("missing %s: %s", want, stderr)
				}
			}
			if tc.exit == 1 && strings.Contains(stderr, "in background") {
				t.Fatal(stderr)
			}
		})
	}
	out, stderr, err := callWaitCLI(waitFixture(t, "recover", "starting"), strings.Fields("create dev --egress offline --wait --ready-timeout 5s"), "")
	if err != nil || !strings.Contains(out, "succeeded") || !strings.Contains(stderr, "still starting in background") || !strings.Contains(stderr, "sandbox box ready") {
		t.Fatal(out, stderr, err)
	}
}
