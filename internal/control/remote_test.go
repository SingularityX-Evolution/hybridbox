package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// loopbackProvider drives the test handlers over real loopback HTTP so tests
// can drop connections, block individual calls and reorder poll responses.
type loopbackProvider struct {
	mockRemote
	origin string
	client *http.Client
}

func (p *loopbackProvider) Origin() string { return p.origin }
func (p *loopbackProvider) Close()         { p.client.CloseIdleConnections() }

func useLoopback(cfg *Config, origin, account string) {
	cfg.RemoteProvider = "mock"
	cfg.RemoteFactories = map[string]RemoteProviderFactory{
		"mock": func(Config) (RemoteProvider, error) {
			return &loopbackProvider{
				mockRemote: mockRemote{fingerprint: hash(account)},
				origin:     origin,
				client:     &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second},
			}, nil
		},
	}
}

func (p *loopbackProvider) call(ctx context.Context, method, path, key string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, p.origin+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return &ProviderRequestError{Unknown: true, Cause: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return &ProviderRequestError{Unknown: true}
	}
	if resp.StatusCode >= 400 {
		return &ProviderAPIError{Status: resp.StatusCode}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (p *loopbackProvider) Create(ctx context.Context, req ProviderCreateRequest, key string) (ProviderOperation, error) {
	var op ProviderOperation
	err := p.call(ctx, "POST", "/v1/machines", key, req, &op)
	return op, err
}

func (p *loopbackProvider) GetMachine(ctx context.Context, id string) (ProviderMachine, error) {
	var m ProviderMachine
	err := p.call(ctx, "GET", "/v1/machines/"+id, "", nil, &m)
	return m, err
}

func (p *loopbackProvider) GetOperation(ctx context.Context, id string) (ProviderOperation, error) {
	var op ProviderOperation
	err := p.call(ctx, "GET", "/v1/operations/"+id, "", nil, &op)
	return op, err
}

func (p *loopbackProvider) Action(ctx context.Context, id, action, key string) (ProviderOperation, error) {
	var op ProviderOperation
	method, path := "POST", "/v1/machines/"+id+"/"+action
	if action == "delete" {
		method, path = "DELETE", "/v1/machines/"+id
	}
	err := p.call(ctx, method, path, key, nil, &op)
	return op, err
}

func (p *loopbackProvider) Exec(ctx context.Context, id string, req ProviderExecRequest) (ProviderExecResult, error) {
	var result ProviderExecResult
	err := p.call(ctx, "POST", "/v1/machines/"+id+"/exec", "", req, &result)
	return result, err
}

func remoteFixture(t *testing.T, role string, handler http.HandlerFunc) *fixture {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	f := newFixture(t, role)
	useLoopback(&f.cfg, upstream.URL, "fixture-account")
	var err error
	f.s.remote, err = configuredRemote(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = bindRemoteIdentity(f.s.store, f.cfg); err != nil {
		t.Fatal(err)
	}
	return f
}

func remoteMachine(id string) ProviderMachine {
	return ProviderMachine{ID: id, Name: "provider-name", State: "running", Runtime: ProviderRuntime{Ready: true},
		Spec: ProviderSpec{VCPUs: 4, MemMiB: 8192, PersistentDiskGiB: 20}}
}

func (f *fixture) restart() {
	f.t.Helper()
	f.http.Close()
	f.client.CloseIdleConnections()
	if err := f.s.Close(); err != nil {
		f.t.Fatal(err)
	}
	f.start()
}

func remoteCreate(t *testing.T, f *fixture, token, name, key string) protocol.RemoteOperation {
	t.Helper()
	status, body := f.request(f.client, token, "POST", "/v1/remote/sandboxes", key,
		protocol.RemoteCreateRequest{Name: name, TemplateID: "agent-browser"})
	return decode[protocol.RemoteOperation](t, status, body, 202)
}

func TestRemoteCreateOwnershipLifecycleAndReplay(t *testing.T) {
	var creates atomic.Int32
	var upstreamKey string
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/machines":
			creates.Add(1)
			upstreamKey = r.Header.Get("Idempotency-Key")
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["vault"] != nil || req["name"] == "my-box" || req["name"] == "" || upstreamKey == "" {
				t.Error("unsafe provider create request")
			}
			write(w, 202, ProviderOperation{ID: "op_create", MachineID: "m_owned", Type: "create", State: "queued"})
		case r.Method == "GET" && r.URL.Path == "/v1/operations/op_create":
			m := remoteMachine("m_owned")
			write(w, 200, ProviderOperation{ID: "op_create", MachineID: "m_owned", Type: "create", State: "succeeded", Machine: &m})
		case r.Method == "GET" && r.URL.Path == "/v1/machines/m_owned":
			write(w, 200, remoteMachine("m_owned"))
		case r.Method == "DELETE" && r.URL.Path == "/v1/machines/m_owned":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Error("missing provider delete key")
			}
			write(w, 202, ProviderOperation{ID: "op_delete", MachineID: "m_owned", Type: "delete", State: "succeeded"})
		default:
			t.Errorf("unexpected upstream %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	})
	op := remoteCreate(t, f, f.alice, "my-box", "create-key-1")
	if upstreamKey != op.ID {
		t.Fatal("upstream key is not persistent local operation ID")
	}
	again := remoteCreate(t, f, f.alice, "my-box", "create-key-1")
	if again.ID != op.ID || creates.Load() != 1 {
		t.Fatal("duplicate create dispatched upstream")
	}
	status, body := f.request(f.client, f.alice, "POST", "/v1/remote/sandboxes", "create-key-1",
		protocol.RemoteCreateRequest{Name: "different", TemplateID: "agent-browser"})
	decode[protocol.APIError](t, status, body, 409)
	status, body = f.request(f.client, f.bob, "GET", "/v1/remote/sandboxes", "", nil)
	if len(decode[[]protocol.RemoteSandbox](t, status, body, 200)) != 0 {
		t.Fatal("cross-user inventory leak")
	}
	for _, path := range []string{"/v1/remote/sandboxes/" + op.SandboxID, "/v1/remote/operations/" + op.ID, "/v1/remote/sandboxes/m_owned"} {
		status, body = f.request(f.client, f.bob, "GET", path, "", nil)
		decode[protocol.APIError](t, status, body, 404)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/remote/operations/"+op.ID, "", nil)
	done := decode[protocol.RemoteOperation](t, status, body, 200)
	if done.State != "succeeded" {
		t.Fatalf("operation: %+v", done)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/remote/sandboxes/"+op.SandboxID, "", nil)
	b := decode[protocol.RemoteSandbox](t, status, body, 200)
	if !b.Ready || b.Name != "my-box" || b.Resources.MemoryMiB != 8192 {
		t.Fatalf("machine mapping: %+v", b)
	}
	actionPath := "/v1/remote/sandboxes/" + op.SandboxID + "/actions"
	status, body = f.request(f.client, f.alice, "POST", actionPath, "delete-key-1", protocol.RemoteActionRequest{Action: "delete"})
	decode[protocol.APIError](t, status, body, 400)
	request := protocol.RemoteActionRequest{Action: "delete", ConfirmDelete: op.SandboxID}
	status, body = f.request(f.client, f.alice, "POST", actionPath, "delete-key-1", request)
	deleted := decode[protocol.RemoteOperation](t, status, body, 202)
	if deleted.State != "succeeded" {
		t.Fatal(deleted)
	}
	status, body = f.request(f.client, f.alice, "POST", actionPath, "delete-key-1", request)
	if decode[protocol.RemoteOperation](t, status, body, 202).ID != deleted.ID {
		t.Fatal("delete replay lost")
	}
	f.restart()
	again = remoteCreate(t, f, f.alice, "my-box", "create-key-1")
	if again.ID != op.ID || creates.Load() != 1 {
		t.Fatal("restart lost idempotency")
	}
}

func TestRemoteUnknownCreateRecoversSameKeyAfterRestart(t *testing.T) {
	var calls atomic.Int32
	var keys []string
	var names []string
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		var input ProviderCreateRequest
		_ = json.NewDecoder(r.Body).Decode(&input)
		names = append(names, input.Name)
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		write(w, 202, ProviderOperation{ID: "op_recovered", MachineID: "m_recovered", Type: "create", State: "running"})
	})
	op := remoteCreate(t, f, f.bob, "recovery", "recover-key")
	if op.State != "unknown" || calls.Load() != 1 {
		t.Fatalf("unexpected recovery behavior: %+v calls=%d", op, calls.Load())
	}
	f.restart()
	again := remoteCreate(t, f, f.bob, "recovery", "recover-key")
	if again.ID != op.ID || again.ProviderOperationID != "op_recovered" || calls.Load() != 2 || keys[0] != keys[1] || names[0] != names[1] {
		t.Fatalf("recovery changed request: %+v keys=%v names=%v", again, keys, names)
	}
}

func TestRemoteConcurrentSubmissionAndSlowExecDoNotBlockCatalog(t *testing.T) {
	createEntered, releaseCreate := make(chan struct{}), make(chan struct{})
	execEntered, releaseExec := make(chan struct{}), make(chan struct{})
	var createOnce, execOnce sync.Once
	var creates, execs atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/machines":
			creates.Add(1)
			close(createEntered)
			<-releaseCreate
			m := remoteMachine("m_slow")
			write(w, 202, ProviderOperation{ID: "op_slow", MachineID: "m_slow", Type: "create", State: "succeeded", Machine: &m})
		case "/v1/machines/m_slow/exec":
			execs.Add(1)
			close(execEntered)
			<-releaseExec
			write(w, 200, ProviderExecResult{Stdout: "output\n", Stderr: "failure\n", ExitCode: 7})
		default:
			t.Errorf("unexpected upstream %s", r.URL.Path)
			w.WriteHeader(500)
		}
	})
	t.Cleanup(func() { createOnce.Do(func() { close(releaseCreate) }); execOnce.Do(func() { close(releaseExec) }) })
	created := make(chan protocol.RemoteOperation, 1)
	go func() { created <- remoteCreate(t, f, f.bob, "slow", "slow-create") }()
	<-createEntered
	// Time-bounded local requests prove the business lock was released.
	quick := &http.Client{Transport: f.client.Transport, Timeout: 2 * time.Second}
	status, body := f.request(quick, f.bob, "POST", "/v1/remote/sandboxes", "slow-create",
		protocol.RemoteCreateRequest{Name: "slow", TemplateID: "agent-browser"})
	pending := decode[protocol.RemoteOperation](t, status, body, 202)
	if pending.State != "pending" || creates.Load() != 1 {
		t.Fatal("concurrent duplicate did not use intent")
	}
	status, body = f.request(quick, f.alice, "GET", "/v1/catalog", "", nil)
	decode[protocol.Catalog](t, status, body, 200)
	createOnce.Do(func() { close(releaseCreate) })
	op := <-created
	result := make(chan protocol.RemoteExecResult, 1)
	go func() {
		status, body := f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes/"+op.SandboxID+"/exec", "",
			protocol.ExecRequest{Argv: []string{"false"}, TimeoutSeconds: 5})
		result <- decode[protocol.RemoteExecResult](t, status, body, 200)
	}()
	<-execEntered
	status, body = f.request(quick, f.alice, "GET", "/v1/catalog", "", nil)
	decode[protocol.Catalog](t, status, body, 200)
	execOnce.Do(func() { close(releaseExec) })
	v := <-result
	if v.ExitCode != 7 || v.State != "completed" || string(v.Stdout) != "output\n" || execs.Load() != 1 {
		t.Fatalf("nonzero exit lost: %+v", v)
	}
}

func TestRemoteExecUnknownValidationAndRevocation(t *testing.T) {
	var execs atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/machines" {
			write(w, 202, ProviderOperation{ID: "op_exec", MachineID: "m_exec", Type: "create", State: "succeeded"})
			return
		}
		execs.Add(1)
		write(w, 503, map[string]any{"error": map[string]any{"code": "host_unavailable", "message": "private-marker-secret echoed private command"}})
	})
	op := remoteCreate(t, f, f.bob, "exec-box", "exec-create")
	path := "/v1/remote/sandboxes/" + op.SandboxID + "/exec"
	for _, req := range []protocol.ExecRequest{
		{Argv: []string{"true"}, TimeoutSeconds: 21},
		{Argv: []string{"true"}, PTY: true},
		{Argv: []string{"true"}, Stdin: []byte{0xff}},
		{Argv: []string{"true\x00"}},
		{Argv: []string{"true"}, Env: map[string]string{"BAD-NAME": "value"}},
	} {
		status, body := f.request(f.client, f.bob, "POST", path, "", req)
		decode[protocol.APIError](t, status, body, 400)
	}
	status, body := f.request(f.client, f.bob, "POST", path, "", protocol.ExecRequest{Argv: []string{"true"}})
	v := decode[protocol.RemoteExecResult](t, status, body, 200)
	if v.State != "unknown" || execs.Load() != 1 || strings.Contains(string(body), "private-marker-") {
		t.Fatal("uncertain execution was retried or leaked error", string(body))
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	if status >= 300 {
		t.Fatalf("revoke failed %d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "POST", path, "", protocol.ExecRequest{Argv: []string{"true"}})
	decode[protocol.APIError](t, status, body, 403)
	status, body = f.request(f.client, f.alice, "POST", "/v1/remote/sandboxes/"+op.SandboxID+"/actions", "restart-revoked",
		protocol.RemoteActionRequest{Action: "start"})
	decode[protocol.APIError](t, status, body, 403)
	if execs.Load() != 1 {
		t.Fatal("revoked owner's resource was executed")
	}
}

func TestRemoteDisabledViewerAndProviderBinding(t *testing.T) {
	f := newFixture(t, "viewer")
	status, body := f.request(f.client, f.alice, "GET", "/v1/remote/sandboxes", "", nil)
	decode[protocol.APIError](t, status, body, 503)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected provider call") }))
	defer upstream.Close()
	useLoopback(&f.cfg, upstream.URL, "fixture-account")
	f.restart()
	status, body = f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes", "viewer-key", protocol.RemoteCreateRequest{Name: "no", TemplateID: "ci"})
	decode[protocol.APIError](t, status, body, 403)
	for _, change := range []func(*Config){
		func(c *Config) { useLoopback(c, upstream.URL, "other-account") },
		func(c *Config) { useLoopback(c, "https://different.example", "other-account") },
	} {
		change(&f.cfg)
		f.restart()
	}
	var value string
	if err := f.s.store.db.QueryRow("SELECT value FROM settings WHERE key='remote_provider_identity'").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(value, "other-account") || !strings.Contains(value, hash("other-account")) {
		t.Fatal("account fingerprint was not bound safely")
	}
	if _, err := configuredRemote(Config{RemoteProvider: "other"}); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if err := bindRemoteProvider(f.s.store, &mockRemote{}); err == nil {
		t.Fatal("empty fingerprint accepted")
	}
}

func TestRemoteRefusesOldUncertainReplay(t *testing.T) {
	var calls atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(500)
	})
	op := remoteCreate(t, f, f.bob, "old", "old-key-123")
	if op.State != "unknown" {
		t.Fatal(op)
	}
	f.s.mu.Lock()
	j, err := get[remoteJournal](f.s.store.db, "remote-operation", op.ID)
	if err == nil {
		j.CreatedAt = time.Now().Add(-7 * 24 * time.Hour)
		err = f.s.tx(func(tx *storeTx) error { return put(tx, "remote-operation", j.ID, j) })
	}
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	status, body := f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes", "old-key-123",
		protocol.RemoteCreateRequest{Name: "old", TemplateID: "agent-browser"})
	decode[protocol.APIError](t, status, body, 409)
	if calls.Load() != 1 {
		t.Fatal("expired idempotency replay dispatched")
	}
}

func TestRemoteRevocationDuringExecSuppressesOutput(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/machines" {
			write(w, 202, ProviderOperation{ID: "op_revoke", MachineID: "m_revoke", Type: "create", State: "succeeded"})
			return
		}
		close(entered)
		<-release
		write(w, 200, ProviderExecResult{Stdout: "private result", ExitCode: 0})
	})
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	op := remoteCreate(t, f, f.bob, "revoked", "revoke-create")
	type response struct {
		status int
		body   []byte
	}
	done := make(chan response, 1)
	go func() {
		status, body := f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes/"+op.SandboxID+"/exec", "",
			protocol.ExecRequest{Argv: []string{"true"}})
		done <- response{status, body}
	}()
	<-entered
	quick := &http.Client{Transport: f.client.Transport, Timeout: 2 * time.Second}
	status, body := f.request(quick, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	if status >= 300 {
		t.Fatalf("revoke blocked %d %s", status, body)
	}
	once.Do(func() { close(release) })
	got := <-done
	if got.status != 403 || strings.Contains(string(got.body), "private result") {
		t.Fatalf("revoked caller received output %d %s", got.status, got.body)
	}
}
