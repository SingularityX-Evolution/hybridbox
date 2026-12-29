package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/testutil/pgtest"
	"tailscale.com/types/key"
)

type fixture struct {
	t          *testing.T
	s          *Server
	http       *httptest.Server
	idp        *httptest.Server
	cfg        Config
	client     *http.Client
	alice, bob string
}

func newFixture(t *testing.T, bobRole string) *fixture {
	t.Helper()
	idp := httptest.NewUnstartedServer(nil)
	dev, e := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if e != nil {
		t.Fatal(e)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	f := &fixture{t: t, idp: idp, cfg: Config{StateDir: t.TempDir(), Issuer: idp.URL, ClientID: "sbx", Project: "poc", Members: map[string]string{"alice": "owner", "bob": bobRole}}}
	t.Cleanup(idp.Close)
	if strings.HasPrefix(t.Name(), "TestPostgresLifecycle/") {
		f.cfg.DatabaseConfigFile = pgtest.New(t)
	}
	f.start()
	t.Cleanup(func() { f.http.Close(); _ = f.s.Close() })
	f.alice = f.login("alice")
	f.bob = f.login("bob")
	return f
}
func (f *fixture) start() {
	s, e := New(f.cfg)
	if e != nil {
		f.t.Fatal(e)
	}
	// Most fixtures replace SQL drivers or clocks directly. Keep their policy
	// refresh deterministic; dedicated policy tests exercise the running loop.
	s.stopIdentityPolicyRefresh()
	if f.cfg.DatabaseConfigFile != "" && (!s.store.db.postgres || s.store.db.conn == nil) {
		_ = s.Close()
		f.t.Fatal("configured fixture did not acquire a PostgreSQL writer")
	}
	h := httptest.NewUnstartedServer(s.Handler())
	h.TLS, e = s.TLSConfig()
	if e != nil {
		f.t.Fatal(e)
	}
	h.StartTLS()
	f.s = s
	f.http = h
	pool := x509.NewCertPool()
	pool.AddCert(s.ca)
	f.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
}
func (f *fixture) login(subject string) string {
	v := strings.Repeat("z", 43)
	sum := sha256.Sum256([]byte(v))
	q := url.Values{"client_id": {"sbx"}, "redirect_uri": {"http://127.0.0.1:12345/callback"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"state"}, "subject": {subject}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := client.Get(f.idp.URL + "/authorize?" + q.Encode())
	if e != nil {
		f.t.Fatal(e)
	}
	_ = r.Body.Close()
	u, e := url.Parse(r.Header.Get("Location"))
	if e != nil {
		f.t.Fatal(e)
	}
	r, e = http.PostForm(f.idp.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"sbx"}, "redirect_uri": {"http://127.0.0.1:12345/callback"}, "code": {u.Query().Get("code")}, "code_verifier": {v}})
	if e != nil {
		f.t.Fatal(e)
	}
	defer r.Body.Close()
	var tok struct {
		ID string `json:"id_token"`
	}
	if e = json.NewDecoder(r.Body).Decode(&tok); e != nil {
		f.t.Fatal(e)
	}
	if tok.ID == "" {
		f.t.Fatal("no ID token")
	}
	return tok.ID
}
func (f *fixture) request(c *http.Client, token, method, path, key string, v any) (int, []byte) {
	f.t.Helper()
	var body io.Reader
	if v != nil {
		b, e := json.Marshal(v)
		if e != nil {
			f.t.Fatal(e)
		}
		body = bytes.NewReader(b)
	}
	r, e := http.NewRequest(method, f.http.URL+path, body)
	if e != nil {
		f.t.Fatal(e)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, e := c.Do(r)
	if e != nil {
		f.t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil {
		f.t.Fatal(e)
	}
	return resp.StatusCode, b
}
func decode[T any](t *testing.T, status int, b []byte, want int) T {
	t.Helper()
	if status != want {
		t.Fatalf("status %d want %d: %s", status, want, b)
	}
	var v T
	if e := json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func (f *fixture) enrollment(ttl int) string {
	status, b := f.request(f.client, f.alice, "POST", "/v1/enrollments", "", map[string]any{"ttl_seconds": ttl})
	v := decode[map[string]any](f.t, status, b, 201)
	return v["token"].(string)
}
func makeCSR(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: b})), k
}
func (f *fixture) enroll(token string) (protocol.Node, *http.Client, protocol.EnrollmentRequest) {
	csr, k := makeCSR(f.t)
	req := protocol.EnrollmentRequest{Name: "node-one", Token: token, CSR: csr}
	status, b := f.request(f.client, "", "POST", "/v1/nodes/enroll", "", req)
	en := decode[protocol.EnrollmentResponse](f.t, status, b, 201)
	der, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		f.t.Fatal(e)
	}
	cert, e := tls.X509KeyPair([]byte(en.Certificate), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if e != nil {
		f.t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(en.CA))
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}}
	return en.Node, c, req
}
func (f *fixture) readyNode() (protocol.Node, *http.Client) {
	n, c, _ := f.enroll(f.enrollment(60))
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}})
	decode[protocol.ReportReceipt](f.t, status, b, 200)
	return n, c
}
func spec(node, name string) protocol.Sandbox {
	return protocol.Sandbox{NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled}, Name: name, NodeID: node, Runtime: "mac-vz", Environment: protocol.Environment{ID: "test-image", Arch: "arm64", Image: "https://example.test/disk", ImageSHA256: strings.Repeat("a", 64)}, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4}}
}
func (f *fixture) create(n protocol.Node, name, token, idem string) protocol.Operation {
	status, b := f.request(f.client, token, "POST", "/v1/sandboxes", idem, spec(n.ID, name))
	return decode[protocol.Operation](f.t, status, b, 202)
}
func TestEnrollmentReplayExpiryAndRoles(t *testing.T) {
	f := newFixture(t, "viewer")
	for _, path := range []string{"/v1/nodes", "/v1/sandboxes", "/v1/services", "/v1/links", "/v1/storage-profiles"} {
		status, _ := f.request(f.client, "", "GET", path, "", nil)
		if status != 401 {
			t.Fatalf("anonymous %s: %d", path, status)
		}
	}
	status, _ := f.request(f.client, f.bob, "POST", "/v1/enrollments", "", map[string]any{})
	if status != 403 {
		t.Fatal("viewer enrollment accepted")
	}
	token := f.enrollment(60)
	_, _, req := f.enroll(token)
	status, _ = f.request(f.client, "", "POST", "/v1/nodes/enroll", "", req)
	if status != 403 {
		t.Fatal("replayed enrollment")
	}
	expired := f.enrollment(1)
	f.s.now = func() time.Time { return time.Now().Add(2 * time.Second) }
	req.Token = expired
	status, _ = f.request(f.client, "", "POST", "/v1/nodes/enroll", "", req)
	if status != 403 {
		t.Fatal("expired enrollment")
	}
	f.s.now = time.Now
	n, c := f.readyNode()
	status, _ = f.request(c, "", "GET", "/v1/nodes", "", nil)
	if status != 403 {
		t.Fatal("node could read user metadata")
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes", "viewer-test", spec(n.ID, "vm"))
	if status != 403 {
		t.Fatal("viewer created VM")
	}
}
func TestIdempotencyOwnershipAndRestartRecovery(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	again := f.create(n, "vm", f.bob, "create-key")
	if op.ID != again.ID {
		t.Fatal("duplicate create")
	}
	status, _ := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "create-key", spec(n.ID, "other"))
	if status != 409 {
		t.Fatal("changed retry accepted")
	}
	status, b := f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, b, 200)
	if len(d.Commands) != 1 || d.Commands[0].Operation.ID != op.ID {
		t.Fatalf("bad commands %+v", d)
	}
	pub := f.s.publicKey()
	f.http.Close()
	if e := f.s.Close(); e != nil {
		t.Fatal(e)
	}
	f.start()
	if f.s.publicKey() != pub {
		t.Fatal("grant signing key rotated on restart")
	}
	retry := f.create(n, "vm", f.bob, "create-key")
	if retry.ID != op.ID {
		t.Fatal("retry after restart created new VM")
	}
	status, b = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d = decode[protocol.Desired](t, status, b, 200)
	if len(d.Commands) != 1 {
		t.Fatal("lost operation after restart")
	}
	status, b = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-one"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	// Cross-owner reads are hidden to an operator, even for known IDs.
	own := f.create(n, "alice-vm", f.alice, "alice-key")
	status, _ = f.request(f.client, f.bob, "GET", "/v1/operations/"+own.ID, "", nil)
	if status != 404 {
		t.Fatal("cross-owner operation visible")
	}
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+own.SandboxID+"/actions", "wrong-owner", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	if status != 404 {
		t.Fatal("cross-owner action accepted")
	}
	// Another enrolled node cannot report this operation.
	_, other, _ := f.enroll(f.enrollment(60))
	status, _ = f.request(other, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "wrong"}}}})
	if status != 403 {
		t.Fatal("foreign report accepted")
	}
}
func TestStaleObservationsAndGeneration(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	status, b = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", "stop-key", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	stop := decode[protocol.Operation](t, status, b, 202)
	status, b = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: stop.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "stopped"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	status, b = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: []protocol.Observation{{SandboxID: op.SandboxID, Generation: 1, Revision: 1, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	sb, e := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if e != nil {
		t.Fatal(e)
	}
	if sb.Observed != "stopped" {
		t.Fatal("stale observation resurrected VM")
	}
	status, b = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", "start-key", protocol.ActionRequest{Action: "start", ExpectedRevision: 2})
	start := decode[protocol.Operation](t, status, b, 202)
	if start.ExpectedRevision != 3 {
		t.Fatal("revision not advanced")
	}
	sb, e = get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if e != nil || sb.Generation != 2 {
		t.Fatal("cold start generation not advanced")
	}
}
func TestGrantRevocationAndSecretRedaction(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	// A storage-level fixture supplies a transport address. No VM or network
	// transport behavior is claimed by this control authorization test.
	n.Address = "secret-transport-address"
	n.PeerKey = key.NewNode().Public().String()
	n.LastSeen = time.Now()
	if e := put(f.s.store.db, "node", n.ID, n); e != nil {
		t.Fatal(e)
	}
	peer := key.NewNode().Public().String()
	status, b = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: op.SandboxID, Action: "exec", SourcePeerKey: peer})
	conn := decode[protocol.Connection](t, status, b, 201)
	g, e := authz.Verify(f.s.grantKey.Public().(ed25519.PublicKey), conn.Grant, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if g.SourcePeerKey != peer || g.TargetGeneration != 1 || g.Actor != "bob" {
		t.Fatalf("wrong grant %+v", g)
	}
	status, b = f.request(f.client, f.alice, "GET", "/v1/nodes", "", nil)
	if status != 200 || bytes.Contains(b, []byte("secret-transport-address")) || bytes.Contains(b, []byte(n.PeerKey)) {
		t.Fatal("node address leaked into catalog")
	}
	status, b = f.request(f.client, f.bob, "POST", "/v1/revocations", "", map[string]string{"kind": "grant", "id": g.ID})
	decode[map[string]bool](t, status, b, 200)
	status, b = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, b, 200)
	if len(d.RevokedGrants) != 1 || d.RevokedGrants[0] != g.ID {
		t.Fatal("grant revoke missing")
	}
	status, b = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, status, b, 200)
	status, _ = f.request(f.client, f.bob, "GET", "/v1/sandboxes", "", nil)
	if status != 403 {
		t.Fatal("revoked member accepted")
	}
	status, b = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "node", "id": n.ID})
	decode[map[string]bool](t, status, b, 200)
	status, _ = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	if status != 403 {
		t.Fatal("revoked node accepted")
	}
}

func TestCapabilityMountAndRoleFailures(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	cases := []struct {
		name   string
		mutate func(*protocol.Sandbox)
		want   int
	}{
		{"wrong-architecture", func(v *protocol.Sandbox) { v.Environment.Arch = "amd64" }, 409},
		{"wrong-project", func(v *protocol.Sandbox) { v.Project = "other" }, 403},
		{"unhashed-image", func(v *protocol.Sandbox) { v.Environment.ImageSHA256 = "" }, 400},
		{"missing-dataset", func(v *protocol.Sandbox) {
			v.Mounts = []protocol.Mount{{Dataset: "unknown", Target: "/data/test", Required: true}}
		}, 400},
		{"forged-owner", func(v *protocol.Sandbox) { v.Owner = "alice" }, 400},
		{"forged-access-policy", func(v *protocol.Sandbox) { v.AccessRevoked = true }, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := spec(n.ID, tc.name)
			tc.mutate(&v)
			status, b := f.request(f.client, f.bob, "POST", "/v1/sandboxes", "create-"+tc.name, v)
			if status != tc.want {
				t.Fatalf("%d: %s", status, b)
			}
		})
	}
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: false}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes", "no-isolation", spec(n.ID, "vm"))
	if status != 409 {
		t.Fatal("unisolated node accepted as isolated")
	}
	profile := protocol.StorageProfile{ID: "market", Name: "market", MetaURL: "redis://user:secret@example.test/1"}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", profile)
	if status != 400 {
		t.Fatal("credentialed storage URL accepted")
	}
	profile.MetaURL = "sqlite3:///workspace/test.db"
	status, b = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", profile)
	decode[protocol.StorageProfile](t, status, b, 201)
	profile.MetaURL = "sqlite3:///workspace/other.db"
	status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", profile)
	if status != 409 {
		t.Fatal("mutable profile accepted")
	}
}

func TestMemberRevocationSuspendsOwnedSandboxOnAdministratorNode(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode() // Node belongs to alice; sandbox belongs to bob.
	op := f.create(n, "bob-running", f.bob, "create-running")
	pending := f.create(n, "bob-pending", f.bob, "create-pending")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	// Persisted fixtures test authorization propagation, not actual transport.
	g := protocol.Grant{ID: "grant-administrator", Actor: "alice", TargetNodeID: n.ID, TargetSandboxID: op.SandboxID, ExpiresAt: time.Now().Add(time.Minute)}
	l := protocol.Link{ID: "link-administrator", Owner: "alice", TargetSandboxID: op.SandboxID, SourceSandboxID: "sbx-other", Project: "poc"}
	if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	if err := put(f.s.store.db, "link", l.ID, l); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
	decode[map[string]bool](t, status, body, 200)
	status, body = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, body, 200)
	if len(d.Commands) != 0 || len(d.RevokedGrants) != 1 || d.RevokedGrants[0] != g.ID || len(d.Links) != 1 || !d.Links[0].Revoked {
		t.Fatal("revocation did not cancel operations and existing access on administrator node")
	}
	for _, b := range d.Sandboxes {
		if !b.AccessRevoked || b.Readiness != "notready" {
			t.Fatal("sandbox access suspension missing")
		}
		if b.ID == op.SandboxID && (b.Observed != "running" || b.Desired != "running") {
			t.Fatal("revocation fabricated a VM stop")
		}
	}
	// Late results from a cancelled operation cannot resurrect access or succeed.
	status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{
		Results:      []protocol.OperationResult{{OperationID: pending.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: pending.SandboxID, State: "running", Ready: true, BootID: "boot-late"}}},
		Observations: []protocol.Observation{{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}},
	})
	decode[protocol.ReportReceipt](t, status, body, 200)
	sb, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || !sb.AccessRevoked || sb.Readiness != "notready" || sb.Observed != "running" {
		t.Fatal("late observation restored revoked access")
	}
	cancelled, err := get[protocol.Operation](f.s.store.db, "operation", pending.ID)
	if err != nil || cancelled.State != "cancelled" {
		t.Fatal("late result resurrected cancelled create")
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: op.SandboxID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
	if status != 409 {
		t.Fatal("administrator could open new revoked sandbox connection")
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/services", "", protocol.Service{SandboxID: op.SandboxID, Name: "api", Port: 8000})
	if status != 403 {
		t.Fatal("revoked sandbox accepted new service")
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+sb.ID+"/actions", "cleanup-stop", protocol.ActionRequest{Action: "stop", ExpectedRevision: sb.Revision})
	stop := decode[protocol.Operation](t, status, body, 202)
	status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: stop.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: sb.ID, State: "stopped"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	status, _ = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+sb.ID+"/actions", "blocked-start", protocol.ActionRequest{Action: "start", ExpectedRevision: 2})
	if status != 403 {
		t.Fatal("revoked sandbox could restart")
	}
}
func TestFalseReadyAndStaleOperationRejected(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, _ := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: false}}}})
	if status != 409 {
		t.Fatal("unready successful create accepted")
	}
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "unknown", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "unknown"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	status, _ = f.request(f.client, f.bob, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", "stop-key", protocol.ActionRequest{Action: "stop", ExpectedRevision: 1})
	if status != 409 {
		t.Fatal("unknown create allowed overlapping action")
	}
	status, b = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, b, 200)
	if len(d.Commands) != 1 || d.Commands[0].Operation.State != "unknown" {
		t.Fatal("unknown operation not offered for reconciliation")
	}
	status, b = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "recovered"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
}

func TestStateLockAndConsistentBackup(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	if other, e := New(f.cfg); e == nil {
		_ = other.Close()
		t.Fatal("two writers acquired same state directory")
	}
	destination := f.cfg.StateDir + "-backup"
	t.Cleanup(func() { _ = os.RemoveAll(destination) })
	if e := f.s.Backup(destination); e != nil {
		t.Fatal(e)
	}
	cfg := f.cfg
	cfg.StateDir = destination
	restored, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	saved, e := get[protocol.Operation](restored.store.db, "operation", op.ID)
	if e != nil || saved.ID != op.ID {
		t.Fatal("operation missing in consistent backup")
	}
	if restored.publicKey() != f.s.publicKey() {
		t.Fatal("backup lost signing key")
	}
	if e = f.s.Backup(destination); e == nil {
		t.Fatal("backup overwrote existing directory")
	}
}

func TestInvalidTokensAndAtomicReportFailure(t *testing.T) {
	f := newFixture(t, "operator")
	parts := strings.Split(f.alice, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + f.idp.URL + `","sub":"bob","aud":"sbx","exp":9999999999}`))
	status, _ := f.request(f.client, strings.Join(parts, "."), "GET", "/v1/nodes", "", nil)
	if status != 401 {
		t.Fatal("tampered JWT accepted")
	}
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, _ = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{
		{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot"}},
		{OperationID: "op-not-owned", State: "failed", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "failed"}},
	}})
	if status != 403 {
		t.Fatalf("invalid report status %d", status)
	}
	saved, e := get[protocol.Operation](f.s.store.db, "operation", op.ID)
	if e != nil {
		t.Fatal(e)
	}
	if saved.State != "pending" {
		t.Fatal("failed report partially committed")
	}
}

func TestUnexpectedRestartDegradesAndRevokes(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "original"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	// Persist an active control grant without claiming transport validation.
	g := protocol.Grant{ID: "grant-test", TargetSandboxID: op.SandboxID, ExpiresAt: time.Now().Add(time.Minute)}
	if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
		t.Fatal(err)
	}
	// A temporary inspection failure must not erase the previous boot identity.
	status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: []protocol.Observation{{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "unknown"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	report := protocol.Report{Observations: []protocol.Observation{{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "unexpected"}}}}
	for range 2 {
		status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", report)
		decode[protocol.ReportReceipt](t, status, body, 200)
	}
	sb, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if sb.Readiness != "degraded" || sb.Reason != "UnexpectedGuestRestart" || sb.BootID != "original" || sb.Generation != 1 {
		t.Fatalf("unexpected boot accepted into existing generation: %+v", sb)
	}
	status, body = f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
	d := decode[protocol.Desired](t, status, body, 200)
	if len(d.RevokedGrants) != 1 || d.RevokedGrants[0] != g.ID {
		t.Fatal("old boot grant remains active")
	}
}

func TestOfflineNodeDoesNotImplyStoppedCompute(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "original"}}}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	// The address is a control-store fixture; this test claims no transport run.
	n.Address, n.PeerKey, n.LastSeen = "fixture-address", key.NewNode().Public().String(), time.Now()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	f.s.now = func() time.Time { return time.Now().Add(31 * time.Second) }
	status, _ = f.request(f.client, f.bob, "POST", "/v1/connections", "", protocol.ConnectionRequest{SandboxID: op.SandboxID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()})
	if status != 409 {
		t.Fatal("offline node accepted a new connection")
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/sandboxes", "", nil)
	all := decode[[]protocol.Sandbox](t, status, body, 200)
	if len(all) != 1 || all[0].Observed != "running" || all[0].Desired != "running" {
		t.Fatal("loss of heartbeat was reported as a guest stop")
	}
}

func TestTrustDomainCannotChangeAndKeysCannotSilentlyRotate(t *testing.T) {
	f := newFixture(t, "operator")
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Project = "another" },
		func(c *Config) { c.Issuer = f.cfg.Issuer + "/different" },
		func(c *Config) { c.ClientID = "another" },
	} {
		cfg := f.cfg
		change(&cfg)
		if s, err := New(cfg); err == nil {
			s.Close()
			t.Fatal("existing state accepted a changed trust domain")
		}
	}
	if err := os.Remove(filepath.Join(f.cfg.StateDir, "grant-key.pem")); err != nil {
		t.Fatal(err)
	}
	if s, err := New(f.cfg); err == nil {
		s.Close()
		t.Fatal("missing signing key silently regenerated")
	}
}

func TestAppliedResultTakesPrecedenceOverRacingObservation(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	result := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "new-boot"}}
	old := protocol.Observation{SandboxID: op.SandboxID, Revision: 1, Generation: 1, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "old-boot"}}
	status, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{result}, Observations: []protocol.Observation{old}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	sb, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || sb.BootID != "new-boot" || sb.Readiness != "ready" {
		t.Fatalf("racing observation overwrote completed operation: %+v, %v", sb, err)
	}
	// Retried terminal results must not hide later genuine health observations.
	old.Runtime = protocol.RuntimeState{ID: op.SandboxID, State: "stopped"}
	status, body = f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{result}, Observations: []protocol.Observation{old}})
	decode[protocol.ReportReceipt](t, status, body, 200)
	sb, err = get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || sb.Observed != "stopped" {
		t.Fatal("duplicate result suppressed fresh observed state")
	}
}

func TestExecGrantListenerPendingOnlyForLiveLease(t *testing.T) {
	f := newFixture(t, "operator")
	n, c := f.readyNode()
	op := f.create(n, "vm", f.bob, "create-key")
	status, b := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-1"}}}})
	decode[protocol.ReportReceipt](t, status, b, 200)
	n.OwnerKind, n.Owner, n.Address, n.PeerKey = "project", f.cfg.Project, "", ""
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	req := protocol.ConnectionRequest{SandboxID: op.SandboxID, Action: "exec", SourcePeerKey: key.NewNode().Public().String()}
	for _, tc := range []struct {
		revoked, live bool
		status        int
		code          string
	}{
		{false, true, 409, "transient_not_ready"}, {false, false, 409, "lease_required"}, {true, true, 403, "forbidden"},
	} {
		n.Revoked = tc.revoked
		if err := put(f.s.store.db, "node", n.ID, n); err != nil {
			t.Fatal(err)
		}
		l := protocol.NodeLease{InstanceID: "listener", Epoch: 3, ExpiresAt: time.Now()}
		if tc.live {
			l.ExpiresAt = l.ExpiresAt.Add(time.Minute)
		}
		if err := put(f.s.store.db, "node-lease", n.ID, l); err != nil {
			t.Fatal(err)
		}
		status, b = f.request(f.client, f.bob, "POST", "/v1/connections", "", req)
		got := decode[protocol.APIError](t, status, b, tc.status)
		if got.Code != tc.code || bytes.Contains(b, []byte(`"dispatched":false`)) != (tc.code == "transient_not_ready") {
			t.Fatal(got.Code)
		}
	}
}
