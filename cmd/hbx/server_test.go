//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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

func TestLoginEnrollmentAndCatalogWithRealTLS(t *testing.T) {
	ctx := context.Background()
	idp := httptest.NewUnstartedServer(nil)
	dev, e := devidp.New("http://"+idp.Listener.Addr().String(), "hybridbox-cli")
	if e != nil {
		t.Fatal(e)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	state := filepath.Join(t.TempDir(), "control")
	srv, e := control.New(control.Config{StateDir: state, Issuer: idp.URL, ClientID: "hybridbox-cli", Project: "poc", Members: map[string]string{"alice": "owner", "bob": "operator"}})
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
	loggedIn, e := client.Load(config)
	if e != nil {
		t.Fatal(e)
	}
	api, e := client.NewCLI(loggedIn, "test")
	if e != nil {
		t.Fatal(e)
	}
	defer api.Close()
	for _, ref := range []string{"oss-access", "oss-secret"} {
		if e = api.Do(ctx, "POST", "/v1/storage-secrets", protocol.StorageSecret{ID: ref, Name: ref}, nil, ""); e != nil {
			t.Fatal(e)
		}
	}
	profileFile := filepath.Join(t.TempDir(), "storage.json")
	profile := protocol.StorageProfile{ID: "shared", Name: "shared", Driver: protocol.StorageDriverOSSFS, OSSFS: &protocol.OSSFSConfig{Endpoint: "https://objects.example", Bucket: "agent-data", AccessKeyIDSecretRef: "oss-access", SecretAccessKeySecretRef: "oss-secret"}}
	profileJSON, _ := json.Marshal(profile)
	if e = os.WriteFile(profileFile, profileJSON, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = call([]string{"storage", "create", "--file", profileFile}, ""); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"storage", "get", "shared"}, {"storage", "list"}} {
		if _, e = call(args, ""); e != nil {
			t.Fatal(e)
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
	args := []string{"create", "--egress", "offline", "--no-wait", "research", "--node", "studio", "--runtime", "mac-vz", "--environment", envFile, "--storage", "shared=team", "--idempotency-key", "same-create-key"}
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
	stopArgs := []string{"stop", "--no-wait", "research", "--idempotency-key", "same-stop-key"}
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
	if _, e = call([]string{"storage", "delete", "shared"}, ""); e == nil {
		t.Fatal("in-use storage profile deleted")
	}
	for _, args := range [][]string{{"catalog", "unexpected"}, {"catalog", "--wait"}} {
		if _, e = call(args, ""); e == nil {
			t.Fatalf("invalid catalog args accepted: %v", args)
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

func TestHelpFull(t *testing.T) {
	out, _, err := callRemoteCLI("", []string{"--help"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"Contributor Node / Host", "Control Plane", "control serve", "db-migrate", "db-verify", "dev-idp serve", "node enrollment create", "node join", "node connect", "node warm-pool status", "panic-stop", "agent ", "doctor", "tenant ", "metering adjust"} {
		if !strings.Contains(out, command) {
			t.Errorf("help is missing %q", command)
		}
	}
	for command, want := range map[string]string{
		"node":     "node warm-pool status",
		"control":  "db-restore-sqlite",
		"dev-idp":  "dev-idp serve",
		"tenant":   "hbx tenant projects use",
		"metering": "hbx metering adjust",
	} {
		out, _, err := callRemoteCLI("", []string{command, "--help"}, "")
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%s --help: expected %q, got %q, %v", command, want, out, err)
		}
	}
}

func TestLoginDiscoveredClientAndHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("HBX_CONFIG", "")
	t.Chdir(t.TempDir())
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "discovered-client")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	c, err := control.New(control.Config{StateDir: t.TempDir(), Issuer: idp.URL, ClientID: "discovered-client", Project: "poc", Members: map[string]string{"alice": "owner"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Production discovery withholds private issuers. Supply loopback metadata
	// only on the fixture so this test can finish the full PKCE exchange.
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/discovery" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("X-HBX-Project") != "" {
				t.Error("credentials on discovery")
			}
			json.NewEncoder(w).Encode(map[string]string{"oidc_issuer": idp.URL, "oidc_client_id": "discovered-client"})
			return
		}
		c.Handler().ServeHTTP(w, r)
	}))
	hs.TLS, err = c.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	hs.StartTLS()
	defer hs.Close()
	_, _, ca, _ := c.TLSFiles()
	t.Setenv("HBX_URL", hs.URL)
	var output bytes.Buffer
	if err = run(t.Context(), []string{"login", "--ca", ca, "--no-browser", "--dev", "--subject", "alice"}, nil, &output, &output); err != nil {
		t.Fatal(err)
	}
	cfg, err := client.Load(filepath.Join(home, defaultConfig))
	if err != nil || cfg.ClientID != "discovered-client" || cfg.Token == "" || strings.Contains(output.String(), cfg.Token) || !strings.Contains(output.String(), hs.URL) {
		t.Fatal("incorrect discovered login")
	}
	if _, err = os.Lstat(defaultConfig); !os.IsNotExist(err) {
		t.Fatal("wrote credentials into checkout")
	}
	// A bare override should reach Save with an absolute parent.
	if err = run(t.Context(), []string{"login", "--config", "client.json", "--ca", ca, "--no-browser", "--dev", "--subject", "alice"}, nil, &output, &output); err != nil {
		t.Fatal(err)
	}
	if saved, err := client.Load("client.json"); err != nil || saved.Token == "" || saved.ClientID != cfg.ClientID {
		t.Fatal("login with a bare config filename did not persist credentials", err)
	}
}
