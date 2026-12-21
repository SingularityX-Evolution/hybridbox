package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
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
}
func TestLoginEnrollmentAndCatalogWithRealTLS(t *testing.T) {
	ctx := context.Background()
	idp := httptest.NewUnstartedServer(nil)
	dev, e := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if e != nil {
		t.Fatal(e)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	state := filepath.Join(t.TempDir(), "control")
	srv, e := control.New(control.Config{StateDir: state, Issuer: idp.URL, ClientID: "sbx", Project: "poc", Members: map[string]string{"alice": "owner", "bob": "operator"}})
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	hs := httptest.NewUnstartedServer(srv.Handler())
	hs.TLS, e = srv.TLSConfig()
	if e != nil {
		t.Fatal(e)
	}
	hs.StartTLS()
	defer hs.Close()
	_, _, ca, _ := srv.TLSFiles()
	config := filepath.Join(t.TempDir(), "client.json")
	call := func(args []string, input string) (string, error) {
		t.Helper()
		var out, errout bytes.Buffer
		e := run(ctx, append([]string{"--config", config, "--json"}, args...), strings.NewReader(input), &out, &errout)
		return out.String(), e
	}
	for _, subject := range []string{"bob", "alice"} {
		out, e := call([]string{"login", "--url", hs.URL, "--ca", ca, "--issuer", idp.URL, "--dev", "--subject", subject}, "")
		if e != nil {
			t.Fatal(e)
		}
		cfg, e := client.Load(config)
		if e != nil || cfg.Token == "" {
			t.Fatal("login not persisted privately")
		}
		if strings.Contains(out, cfg.Token) {
			t.Fatal("login printed token")
		}
		if subject == "bob" {
			if _, e = call([]string{"node", "enrollment", "create"}, ""); e == nil {
				t.Fatal("operator issued enrollment")
			}
		}
	}
	out, e := call([]string{"node", "enrollment", "create", "--project", "poc", "--ttl", "1m"}, "")
	if e != nil {
		t.Fatal(e)
	}
	var enrollment struct {
		Token string `json:"token"`
	}
	if e = json.Unmarshal([]byte(out), &enrollment); e != nil {
		t.Fatal(e)
	}
	nodeState := filepath.Join(t.TempDir(), "node")
	out, e = call([]string{"node", "join", "--name", "studio", "--state", nodeState, "--token-stdin"}, enrollment.Token+"\n")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out, enrollment.Token) {
		t.Fatal("join echoed enrollment")
	}
	nc, e := client.Load(filepath.Join(nodeState, "node.json"))
	if e != nil {
		t.Fatal(e)
	}
	if nc.Token != "" || nc.NodeID == "" {
		t.Fatal("node config retained user token or lost identity")
	}
	device, e := client.New(nc)
	if e != nil {
		t.Fatal(e)
	}
	defer device.Close()
	var desired protocol.Desired
	if e = device.Do(ctx, "GET", "/v1/nodes/self/commands", nil, &desired, ""); e != nil {
		t.Fatal(e)
	}
	if e = device.Do(ctx, "POST", "/v1/nodes/self/reports", protocol.Report{Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}}, nil, ""); e != nil {
		t.Fatal(e)
	}
	envFile := filepath.Join(t.TempDir(), "environment.json")
	env := protocol.Environment{ID: "fixture", Arch: "arm64", Image: "https://example.test/disk", ImageSHA256: strings.Repeat("a", 64)}
	data, _ := json.Marshal(env)
	if e = os.WriteFile(envFile, data, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"create", "research", "--node", "studio", "--runtime", "mac-vz", "--environment", envFile, "--idempotency-key", "same-create-key"}
	first, e := call(args, "")
	if e != nil {
		t.Fatal(e)
	}
	second, e := call(args, "")
	if e != nil || first != second {
		t.Fatal("CLI retry changed create identity")
	}
	var created protocol.Operation
	if e = json.Unmarshal([]byte(first), &created); e != nil {
		t.Fatal(e)
	}
	if e = device.Do(ctx, "POST", "/v1/nodes/self/reports", protocol.Report{Results: []protocol.OperationResult{{OperationID: created.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: created.SandboxID, State: "running", Ready: true, BootID: "fixture-boot"}}}}, nil, ""); e != nil {
		t.Fatal(e)
	}
	stopArgs := []string{"stop", "research", "--idempotency-key", "same-stop-key"}
	firstStop, e := call(stopArgs, "")
	if e != nil {
		t.Fatal(e)
	}
	secondStop, e := call(stopArgs, "")
	if e != nil || firstStop != secondStop {
		t.Fatal("CLI action retry did not recover previous revision")
	}
	for _, args := range [][]string{{"nodes"}, {"list"}, {"operations"}, {"catalog"}, {"service", "list"}, {"link", "list"}, {"storage", "list"}} {
		if _, e = call(args, ""); e != nil {
			t.Fatal(e)
		}
	}
	out, e = call([]string{"catalog"}, "")
	if e != nil {
		t.Fatal(e)
	}
	var catalog protocol.Catalog
	if e = json.Unmarshal([]byte(out), &catalog); e != nil || len(catalog.Nodes) != 1 || len(catalog.Sandboxes) != 1 || len(catalog.Operations) != 2 || catalog.Storage == nil {
		t.Fatalf("catalog CLI did not return the aggregate directory: %s, err=%v", out, e)
	}
	for _, args := range [][]string{{"catalog", "unexpected"}, {"catalog", "--wait"}} {
		if _, e = call(args, ""); e == nil {
			t.Fatalf("invalid catalog args accepted: %v", args)
		}
	}
}
