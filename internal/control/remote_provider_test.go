package control

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Existing binding tests exercise configurations without starting a server.
func bindRemoteIdentity(st *store, cfg Config) error {
	p, err := configuredRemote(cfg)
	if err != nil {
		return err
	}
	if p != nil {
		defer p.Close()
	}
	return bindRemoteProvider(st, p)
}

type mockRemote struct {
	fingerprint string
}

func (*mockRemote) Name() string          { return "mock" }
func (*mockRemote) Origin() string        { return "https://mock.example" }
func (p *mockRemote) Fingerprint() string { return p.fingerprint }
func (*mockRemote) Close()                {}
func (*mockRemote) Templates(context.Context) ([]ProviderTemplate, error) {
	return []ProviderTemplate{{ProviderTemplateRef: ProviderTemplateRef{ID: "agent-browser"}}}, nil
}

func (*mockRemote) Create(_ context.Context, req ProviderCreateRequest, key string) (ProviderOperation, error) {
	if req.Name == "" || req.Metadata["hybridbox_id"] != req.Name || key == "" || req.TemplateID != "agent-browser" {
		return ProviderOperation{}, errors.New("bad create")
	}
	return ProviderOperation{ID: key, MachineID: "vm01", Type: "create", State: "queued"}, nil
}

func (*mockRemote) GetOperation(_ context.Context, id string) (ProviderOperation, error) {
	return ProviderOperation{ID: id, MachineID: "vm01", Type: "create", State: "succeeded"}, nil
}

func (*mockRemote) GetMachine(_ context.Context, id string) (ProviderMachine, error) {
	return ProviderMachine{ID: id, State: "running", Runtime: ProviderRuntime{Ready: true}}, nil
}

func (*mockRemote) Exec(_ context.Context, id string, req ProviderExecRequest) (ProviderExecResult, error) {
	return ProviderExecResult{Stdout: id + "/" + req.Argv[0]}, nil
}

func (*mockRemote) Action(_ context.Context, id, action, key string) (ProviderOperation, error) {
	return ProviderOperation{ID: key, MachineID: id, Type: action, State: "succeeded"}, nil
}

func TestRemoteProviderFactoryAndRoutes(t *testing.T) {
	f := newFixture(t, "viewer")
	f.cfg.RemoteProvider = "mock"
	f.cfg.RemoteFactories = map[string]RemoteProviderFactory{
		"mock": func(Config) (RemoteProvider, error) { return &mockRemote{fingerprint: "account1"}, nil },
	}
	f.restart()
	status, raw := f.request(f.client, f.alice, "GET", "/v1/remote/templates", "", nil)
	if v := decode[[]ProviderTemplate](t, status, raw, 200); len(v) != 1 || v[0].ID != "agent-browser" {
		t.Fatalf("templates: %+v", v)
	}
	create := remoteCreate(t, f, f.alice, "example", "mock-create")
	if create.State != "queued" || create.ProviderOperationID != create.ID {
		t.Fatalf("create: %+v", create)
	}
	f.restart()
	status, raw = f.request(f.client, f.alice, "GET", "/v1/remote/operations/"+create.ID, "", nil)
	if op := decode[protocol.RemoteOperation](t, status, raw, 200); op.State != "succeeded" {
		t.Fatalf("poll: %+v", op)
	}
	path := "/v1/remote/sandboxes/" + create.SandboxID
	status, raw = f.request(f.client, f.alice, "GET", path, "", nil)
	if b := decode[protocol.RemoteSandbox](t, status, raw, 200); b.Provider != "mock" || !b.Ready {
		t.Fatalf("machine: %+v", b)
	}
	status, raw = f.request(f.client, f.alice, "POST", path+"/exec", "", protocol.ExecRequest{Argv: []string{"date"}})
	if result := decode[protocol.RemoteExecResult](t, status, raw, 200); string(result.Stdout) != "vm01/date" {
		t.Fatalf("exec: %+v", result)
	}
	status, raw = f.request(f.client, f.alice, "POST", path+"/actions", "mock-stop", protocol.RemoteActionRequest{Action: "stop"})
	if op := decode[protocol.RemoteOperation](t, status, raw, 202); op.State != "succeeded" || op.Action != "stop" {
		t.Fatalf("action: %+v", op)
	}
	if err := bindRemoteProvider(f.s.store, &mockRemote{fingerprint: "account2"}); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("accepted changed credentials: %v", err)
	}
}

func TestRemoteRequiresRegistration(t *testing.T) {
	if len(builtinRemoteFactories) != 0 {
		t.Fatal("unexpected built-in remote provider")
	}
	if _, err := configuredRemote(Config{RemoteProvider: "mock"}); err == nil {
		t.Fatal("unregistered provider accepted")
	}
}

type mutableRemote struct {
	mockRemote
	name, origin string
}

func (p *mutableRemote) Name() string   { return p.name }
func (p *mutableRemote) Origin() string { return p.origin }

func TestRemoteProviderCachesIdentity(t *testing.T) {
	f := newFixture(t, "viewer")
	p := &mutableRemote{mockRemote: mockRemote{fingerprint: "original"}, name: "mock", origin: "https://example.org"}
	f.cfg.RemoteProvider = "mock"
	f.cfg.RemoteFactories = map[string]RemoteProviderFactory{
		"mock": func(Config) (RemoteProvider, error) { return p, nil },
	}
	f.restart()
	p.name, p.origin, p.fingerprint = "", "https://secret@example.org", "changed"
	if f.s.remote.Name() != "mock" || f.s.remote.Origin() != "https://example.org" ||
		f.s.remote.Fingerprint() != "original" || f.s.remoteDisplayName() != "Mock" {
		t.Fatal("provider changed the validated identity")
	}
	create := remoteCreate(t, f, f.alice, "example", "mock-create")
	box, err := get[protocol.RemoteSandbox](f.s.store.db, "remote-sandbox", create.SandboxID)
	if err != nil || box.Provider != "mock" {
		t.Fatalf("journal used an unbound name: %q, %v", box.Provider, err)
	}
	if err := bindRemoteProvider(f.s.store, f.s.remote); err != nil {
		t.Fatal(err)
	}
	var saved string
	err = f.s.store.db.QueryRow("SELECT value FROM settings WHERE key='remote_provider_identity'").Scan(&saved)
	if err != nil || saved != `["mock","https://example.org","original"]` {
		t.Fatalf("unexpected provider binding: %v", err)
	}
}

func TestRemoteProviderRejectsUnsafeOrigin(t *testing.T) {
	for _, origin := range []string{
		"", "relative", "//host", "https://", "https://host:bad", "https://host/%2f", "https://host/path",
		"https://secret@host", "https://user:secret@host", "https://host?secret", "https://host?",
		"https://host#secret", "https://host#", "https://host/%secret",
	} {
		p := &mutableRemote{mockRemote: mockRemote{fingerprint: "original"}, name: "mock", origin: origin}
		cfg := Config{RemoteProvider: "mock", RemoteFactories: map[string]RemoteProviderFactory{
			"mock": func(Config) (RemoteProvider, error) { return p, nil },
		}}
		if _, err := configuredRemote(cfg); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("accepted or disclosed unsafe origin %q: %v", origin, err)
		}
	}
}
