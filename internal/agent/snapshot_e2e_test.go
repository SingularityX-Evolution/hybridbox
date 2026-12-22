package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

type workspaceMockRuntime struct {
	mu       sync.Mutex
	rootDirs map[string]string
	states   map[string]protocol.RuntimeState
	baseDir  string
}

func newWorkspaceMockRuntime(baseDir string) *workspaceMockRuntime {
	return &workspaceMockRuntime{
		rootDirs: make(map[string]string),
		states:   make(map[string]protocol.RuntimeState),
		baseDir:  baseDir,
	}
}

func (r *workspaceMockRuntime) dirFor(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d, ok := r.rootDirs[id]; ok {
		return d
	}
	d := filepath.Join(r.baseDir, id)
	_ = os.MkdirAll(d, 0755)
	r.rootDirs[id] = d
	return d
}

func (r *workspaceMockRuntime) Probe(context.Context) protocol.Capability {
	return protocol.Capability{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}
}

func (r *workspaceMockRuntime) Create(_ context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	_ = r.dirFor(s.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	st := protocol.RuntimeState{ID: s.ID, State: "running", Ready: true, BootID: "boot-" + s.ID}
	r.states[s.ID] = st
	return st, nil
}

func (r *workspaceMockRuntime) Inspect(_ context.Context, id string) (protocol.RuntimeState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st, ok := r.states[id]; ok {
		return st, nil
	}
	return protocol.RuntimeState{ID: id, State: "absent"}, nil
}

func (r *workspaceMockRuntime) Start(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
	return r.Create(ctx, s)
}

func (r *workspaceMockRuntime) Stop(_ context.Context, id string, force bool) (protocol.RuntimeState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := protocol.RuntimeState{ID: id, State: "stopped", Unclean: force}
	r.states[id] = st
	return st, nil
}

func (r *workspaceMockRuntime) DeleteCompute(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states[id] = protocol.RuntimeState{ID: id, State: "deleted"}
	return nil
}

func (r *workspaceMockRuntime) Endpoint(_ context.Context, id string) (protocol.GuestEndpoint, error) {
	return protocol.GuestEndpoint{Address: "boot-" + id}, nil
}

func (r *workspaceMockRuntime) ExportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	return snapshot.ExportTree(ctx, r.dirFor(sb.ID), snapshot.DefaultTreeLimits(), emit)
}

func (r *workspaceMockRuntime) ImportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	return snapshot.ImportTree(ctx, r.dirFor(sb.ID), entries, open, snapshot.ImportOptions{})
}

func issueDevToken(t *testing.T, idpURL, subject string) string {
	t.Helper()
	v := strings.Repeat("z", 43)
	sum := sha256.Sum256([]byte(v))
	q := url.Values{
		"client_id":             {"sbx"},
		"redirect_uri":          {"http://127.0.0.1:12345/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"state"},
		"subject":               {subject},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := hc.Get(idpURL + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	r, err = http.PostForm(idpURL+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"sbx"},
		"redirect_uri":  {"http://127.0.0.1:12345/callback"},
		"code":          {u.Query().Get("code")},
		"code_verifier": {v},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var tok struct {
		ID string `json:"id_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&tok); err != nil || tok.ID == "" {
		t.Fatalf("token decode failed: %v", err)
	}
	return tok.ID
}

func TestEndToEndControlLocalStoreAgentSnapshotLifecycle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Start dev OIDC IdP + Control Plane with --snapshot-store-local-dir + KEK.
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()

	kekPath := filepath.Join(tmp, "snapshot.kek")
	kekSum := sha256.Sum256([]byte("e2e-kek-secret"))
	if err := os.WriteFile(kekPath, []byte(hex.EncodeToString(kekSum[:])), 0600); err != nil {
		t.Fatal(err)
	}
	localStoreDir := filepath.Join(tmp, "snapshot-objects")

	ctrl, err := control.New(control.Config{
		StateDir:              filepath.Join(tmp, "control-state"),
		Issuer:                idp.URL,
		ClientID:              "sbx",
		Project:               "poc",
		Members:               map[string]string{"alice": "owner"},
		SnapshotStoreLocalDir: localStoreDir,
		SnapshotKEKPath:       kekPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	ts := httptest.NewUnstartedServer(ctrl.Handler())
	ts.TLS, err = ctrl.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()
	defer ts.Close()

	_, _, caFile, err := ctrl.TLSFiles()
	if err != nil {
		t.Fatal(err)
	}
	aliceToken := issueDevToken(t, idp.URL, "alice")
	userClient, err := client.New(client.Config{URL: ts.URL, CAFile: caFile, Token: aliceToken, Project: "poc"})
	if err != nil {
		t.Fatal(err)
	}
	defer userClient.Close()

	// 2. Enroll a real node with mTLS identity.
	var enrollTok struct {
		Token string `json:"token"`
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/enrollments", map[string]any{"project": "poc", "ttl_seconds": 600}, &enrollTok, ""); err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-e2e"}}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled protocol.EnrollmentResponse
	if err := userClient.Do(ctx, http.MethodPost, "/v1/nodes/enroll", protocol.EnrollmentRequest{
		Name:  "node-e2e",
		Token: enrollTok.Token,
		CSR:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	}, &enrolled, ""); err != nil {
		t.Fatal(err)
	}

	nodeDir := filepath.Join(tmp, "node-state")
	if err := os.MkdirAll(nodeDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(nodeDir, "node.pem")
	keyPath := filepath.Join(nodeDir, "node-key.pem")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(nodePriv)
	if err := os.WriteFile(certPath, []byte(enrolled.Certificate), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	nodeClientCfg := client.Config{
		URL:      ts.URL,
		CAFile:   caFile,
		Project:  "poc",
		NodeID:   enrolled.Node.ID,
		CertFile: certPath,
		KeyFile:  keyPath,
	}
	nodeClient, err := client.New(nodeClientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()

	pubKeyBytes, err := base64.StdEncoding.DecodeString(enrolled.GrantPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Construct real agent with mock SnapshotWorkspaceRuntime supporting both arm64 & amd64 recipes.
	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "workspaces"))
	armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}
	amdRecipe := protocol.Environment{ID: "env-amd", Arch: "amd64", Image: "/img/amd", ImageSHA256: strings.Repeat("b", 64), Kernel: "/img/vmlinux", KernelSHA256: strings.Repeat("c", 64), HelperPath: "/bin/helper"}

	jdir := filepath.Join(nodeDir, "journal")
	_ = os.MkdirAll(jdir, 0700)
	j, _ := loadJournal(jdir)
	a := &agent{
		cfg: Config{
			StateDir:        nodeDir,
			RuntimeStateDir: filepath.Join(nodeDir, "runtime"),
			HelperPath:      "/bin/helper",
			Client:          nodeClientCfg,
			CommandTimeout:  30 * time.Second,
		},
		control: nodeClient,
		recipes: map[string]protocol.Environment{armRecipe.ID: armRecipe, amdRecipe.ID: amdRecipe},
		runtimes: map[string]protocol.Runtime{
			"mac-vz":            rt,
			"linux-firecracker": rt,
		},
		guest: func(protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: "boot-ready"} },
		capabilities: []protocol.Capability{
			{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true},
			{Runtime: "linux-firecracker", Arch: "amd64", Available: true, NetworkIsolation: true},
		},
		public:       ed25519.PublicKey(pubKeyBytes),
		journal:      j,
		journalDir:   jdir,
		local:        map[string]observed{},
		pending:      map[string]protocol.OperationResult{},
		observations: map[string]protocol.Observation{},
		forwards:     map[string]*storage.ForwardSet{},
		forwardBoot:  map[string]string{},
		prepared:     map[string]string{},
		runContext:   ctx,
	}
	a.guest = func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} }

	stepAgent := func() {
		t.Helper()
		if err := a.sync(ctx); err != nil {
			t.Fatalf("agent sync failed: %v", err)
		}
		if err := a.reconcile(ctx); err != nil {
			t.Fatalf("agent reconcile failed: %v", err)
		}
		if err := a.sync(ctx); err != nil {
			t.Fatalf("agent sync-after-reconcile failed: %v", err)
		}
	}

	// Register capabilities on control plane.
	stepAgent()

	// 4. Create source arm64 sandbox and populate its workspace (~3 MiB).
	var createOp protocol.Operation
	srcSpec := protocol.Sandbox{
		Name:        "src-arm",
		NodeID:      enrolled.Node.ID,
		Runtime:     "mac-vz",
		Environment: protocol.Environment{ID: armRecipe.ID, Arch: armRecipe.Arch, Image: armRecipe.Image, ImageSHA256: armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", srcSpec, &createOp, "e2e-create-src"); err != nil {
		t.Fatal(err)
	}
	stepAgent()

	srcDir := rt.dirFor(createOp.SandboxID)
	fileA := bytes.Repeat([]byte("ABCDEF0123456789"), 128<<10) // 2 MiB
	fileB := bytes.Repeat([]byte("hello-workspace-"), 64<<10)  // 1 MiB
	if err := os.MkdirAll(filepath.Join(srcDir, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "src", "big.dat"), fileA, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "src", "edit.dat"), fileB, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("big.dat", filepath.Join(srcDir, "src", "current")); err != nil {
		t.Fatal(err)
	}

	// 5. Create full snapshot S1 via client API & execute via real agent.
	snap1Resp, err := userClient.CreateSnapshot(ctx, createOp.SandboxID, protocol.SnapshotCreateRequest{Name: "v1"}, "e2e-snap-v1")
	if err != nil {
		t.Fatal(err)
	}
	stepAgent()

	snap1, err := userClient.GetSnapshot(ctx, snap1Resp.SnapshotID)
	if err != nil || snap1.State != protocol.SnapshotStateReady || snap1.Signature == "" || snap1.ChunkCount == 0 {
		t.Fatalf("S1 not ready: %+v err=%v", snap1, err)
	}

	// 6. Modify small file & take incremental snapshot S2 with parent=S1.
	if err := os.WriteFile(filepath.Join(srcDir, "src", "note.txt"), []byte("incremental change"), 0644); err != nil {
		t.Fatal(err)
	}
	snap2Resp, err := userClient.CreateSnapshot(ctx, createOp.SandboxID, protocol.SnapshotCreateRequest{
		Name:             "v2",
		ParentSnapshotID: snap1.SnapshotID,
	}, "e2e-snap-v2")
	if err != nil {
		t.Fatal(err)
	}
	stepAgent()

	snap2, err := userClient.GetSnapshot(ctx, snap2Resp.SnapshotID)
	if err != nil || snap2.State != protocol.SnapshotStateReady || snap2.ParentSnapshotID != snap1.SnapshotID {
		t.Fatalf("S2 not ready: %+v err=%v", snap2, err)
	}

	// 7. Delete S1 while S2 is still ready -> S2 must still restore cleanly using ancestor DEK & kept chunks!
	if _, err := userClient.DeleteSnapshot(ctx, snap1.SnapshotID); err != nil {
		t.Fatal(err)
	}

	// 8. Create cross-arch (amd64 linux-firecracker) sandbox restoring from S2!
	var restoreOp protocol.Operation
	dstSpec := protocol.Sandbox{
		Name:           "dst-amd",
		NodeID:         enrolled.Node.ID,
		Runtime:        "linux-firecracker",
		FromSnapshotID: snap2.SnapshotID,
		Environment:    protocol.Environment{ID: amdRecipe.ID, Arch: amdRecipe.Arch, Image: amdRecipe.Image, ImageSHA256: amdRecipe.ImageSHA256, Kernel: amdRecipe.Kernel, KernelSHA256: amdRecipe.KernelSHA256},
		Resources:      protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", dstSpec, &restoreOp, "e2e-restore-dst"); err != nil {
		t.Fatal(err)
	}

	// Active restore blocks DELETE S2 with 409!
	if _, err := userClient.DeleteSnapshot(ctx, snap2.SnapshotID); err == nil {
		t.Fatal("expected 409 when deleting snapshot with active restore")
	}

	stepAgent()

	// Verify restored workspace matches source byte-for-byte!
	dstDir := rt.dirFor(restoreOp.SandboxID)
	gotA, err := os.ReadFile(filepath.Join(dstDir, "src", "big.dat"))
	if err != nil || !bytes.Equal(gotA, fileA) {
		t.Fatalf("restored big.dat mismatch: err=%v len=%d", err, len(gotA))
	}
	gotNote, err := os.ReadFile(filepath.Join(dstDir, "src", "note.txt"))
	if err != nil || string(gotNote) != "incremental change" {
		t.Fatalf("restored note.txt mismatch: %q %v", string(gotNote), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dstDir, "src", "current"))
	if err != nil || linkTarget != "big.dat" {
		t.Fatalf("restored symlink mismatch: %q %v", linkTarget, err)
	}

	// 9. After restore succeeds, DELETE S2 succeeds.
	deleted, err := userClient.DeleteSnapshot(ctx, snap2.SnapshotID)
	if err != nil || deleted.State != protocol.SnapshotStateDeleting {
		t.Fatalf("delete S2 failed: %+v err=%v", deleted, err)
	}
	listed, err := userClient.ListSnapshots(ctx, "")
	if err != nil || len(listed) != 0 {
		t.Fatalf("expected 0 live snapshots after deleting S1 and S2, got %d err=%v", len(listed), err)
	}
}

type e2eHarness struct {
	ctrl       *control.Server
	ts         *httptest.Server
	userClient *client.Client
	nodeClient *client.Client
	nodeID     string
	nodeDir    string
	nodeCfg    client.Config
	pubKey     ed25519.PublicKey
	armRecipe  protocol.Environment
	amdRecipe  protocol.Environment
}

func startE2EHarness(t *testing.T) *e2eHarness {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()

	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	t.Cleanup(idp.Close)

	kekPath := filepath.Join(tmp, "snapshot.kek")
	kekSum := sha256.Sum256([]byte("e2e-harness-kek"))
	if err := os.WriteFile(kekPath, []byte(hex.EncodeToString(kekSum[:])), 0600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := control.New(control.Config{
		StateDir:              filepath.Join(tmp, "control-state"),
		Issuer:                idp.URL,
		ClientID:              "sbx",
		Project:               "poc",
		Members:               map[string]string{"alice": "owner"},
		SnapshotStoreLocalDir: filepath.Join(tmp, "snapshot-objects"),
		SnapshotKEKPath:       kekPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	ts := httptest.NewUnstartedServer(ctrl.Handler())
	ts.TLS, err = ctrl.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	_, _, caFile, err := ctrl.TLSFiles()
	if err != nil {
		t.Fatal(err)
	}
	aliceToken := issueDevToken(t, idp.URL, "alice")
	userClient, err := client.New(client.Config{URL: ts.URL, CAFile: caFile, Token: aliceToken, Project: "poc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(userClient.Close)

	var enrollTok struct {
		Token string `json:"token"`
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/enrollments", map[string]any{"project": "poc", "ttl_seconds": 600}, &enrollTok, ""); err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-h"}}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled protocol.EnrollmentResponse
	if err := userClient.Do(ctx, http.MethodPost, "/v1/nodes/enroll", protocol.EnrollmentRequest{
		Name:  "node-h",
		Token: enrollTok.Token,
		CSR:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	}, &enrolled, ""); err != nil {
		t.Fatal(err)
	}

	nodeDir := filepath.Join(tmp, "node-state")
	_ = os.MkdirAll(nodeDir, 0700)
	certPath := filepath.Join(nodeDir, "node.pem")
	keyPath := filepath.Join(nodeDir, "node-key.pem")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(nodePriv)
	_ = os.WriteFile(certPath, []byte(enrolled.Certificate), 0600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)

	nodeCfg := client.Config{
		URL:      ts.URL,
		CAFile:   caFile,
		Project:  "poc",
		NodeID:   enrolled.Node.ID,
		CertFile: certPath,
		KeyFile:  keyPath,
	}
	nodeClient, err := client.New(nodeCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nodeClient.Close)

	pubKeyBytes, err := base64.StdEncoding.DecodeString(enrolled.GrantPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return &e2eHarness{
		ctrl:       ctrl,
		ts:         ts,
		userClient: userClient,
		nodeClient: nodeClient,
		nodeID:     enrolled.Node.ID,
		nodeDir:    nodeDir,
		nodeCfg:    nodeCfg,
		pubKey:     ed25519.PublicKey(pubKeyBytes),
		armRecipe:  protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"},
		amdRecipe:  protocol.Environment{ID: "env-amd", Arch: "amd64", Image: "/img/amd", ImageSHA256: strings.Repeat("b", 64), Kernel: "/img/vmlinux", KernelSHA256: strings.Repeat("c", 64), HelperPath: "/bin/helper"},
	}
}

func (h *e2eHarness) newAgent(t *testing.T, rt protocol.Runtime) *agent {
	t.Helper()
	jdir := filepath.Join(h.nodeDir, "journal")
	_ = os.MkdirAll(jdir, 0700)
	j, err := loadJournal(jdir)
	if err != nil {
		t.Fatal(err)
	}
	return &agent{
		cfg: Config{
			StateDir:        h.nodeDir,
			RuntimeStateDir: filepath.Join(h.nodeDir, "runtime"),
			HelperPath:      "/bin/helper",
			Client:          h.nodeCfg,
			CommandTimeout:  180 * time.Second,
		},
		control: h.nodeClient,
		recipes: map[string]protocol.Environment{h.armRecipe.ID: h.armRecipe, h.amdRecipe.ID: h.amdRecipe},
		runtimes: map[string]protocol.Runtime{
			"mac-vz":            rt,
			"linux-firecracker": rt,
		},
		guest: func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
		capabilities: []protocol.Capability{
			{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true},
			{Runtime: "linux-firecracker", Arch: "amd64", Available: true, NetworkIsolation: true},
		},
		public:       h.pubKey,
		journal:      j,
		journalDir:   jdir,
		local:        map[string]observed{},
		pending:      map[string]protocol.OperationResult{},
		observations: map[string]protocol.Observation{},
		forwards:     map[string]*storage.ForwardSet{},
		forwardBoot:  map[string]string{},
		prepared:     map[string]string{},
		runContext:   context.Background(),
	}
}

func TestEndToEndLargeSnapshot6000ChunksPaginationAndReplay(t *testing.T) {
	// P1-1: Verify 6,100 unique chunks (>1.5 MiB if inlined into heartbeat JSON)
	// complete cleanly via out-of-band chunk registration, survive simulated agent
	// restart with multiple completed results replayed in one report, and restore
	// cleanly via paginated presigned GET URLs!
	ctx := context.Background()
	h := startE2EHarness(t)
	rt := newWorkspaceMockRuntime(filepath.Join(t.TempDir(), "workspaces"))
	a := h.newAgent(t, rt)
	step := func(ag *agent) {
		t.Helper()
		if err := ag.sync(ctx); err != nil {
			t.Fatalf("sync failed: %v", err)
		}
		if err := ag.reconcile(ctx); err != nil {
			t.Fatalf("reconcile failed: %v", err)
		}
		if err := ag.sync(ctx); err != nil {
			t.Fatalf("post-reconcile sync failed: %v", err)
		}
	}
	step(a)

	// Create two source sandboxes.
	var sb1Op, sb2Op protocol.Operation
	spec1 := protocol.Sandbox{
		Name: "big-src", NodeID: h.nodeID, Runtime: "mac-vz",
		Environment: protocol.Environment{ID: h.armRecipe.ID, Arch: h.armRecipe.Arch, Image: h.armRecipe.Image, ImageSHA256: h.armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	spec2 := spec1
	spec2.Name = "second-src"
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", spec1, &sb1Op, "big-src-1"); err != nil {
		t.Fatal(err)
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", spec2, &sb2Op, "big-src-2"); err != nil {
		t.Fatal(err)
	}
	step(a)

	// Populate 6,100 unique files in sb1 (= 6,100 unique encrypted chunks) and 10 files in sb2.
	const totalChunks = 6100
	dir1 := rt.dirFor(sb1Op.SandboxID)
	for i := 0; i < totalChunks; i++ {
		sub := filepath.Join(dir1, fmt.Sprintf("b%02d", i/100))
		if i%100 == 0 {
			if err := os.MkdirAll(sub, 0755); err != nil {
				t.Fatal(err)
			}
		}
		p := filepath.Join(sub, fmt.Sprintf("f%04d.txt", i))
		if err := os.WriteFile(p, []byte(fmt.Sprintf("unique-chunk-payload-%06d-hybridbox", i)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	dir2 := rt.dirFor(sb2Op.SandboxID)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(dir2, fmt.Sprintf("s%02d.txt", i)), []byte(fmt.Sprintf("second-%d", i)), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Schedule both snapshots and execute them while keeping a.refreshed alive
	// (simulating the agent's concurrent heartbeat ticker), then simulate agent
	// crash BEFORE reporting either result!
	s1Resp, err := h.userClient.CreateSnapshot(ctx, sb1Op.SandboxID, protocol.SnapshotCreateRequest{Name: "big-6100"}, "snap-6100-key")
	if err != nil {
		t.Fatal(err)
	}
	s2Resp, err := h.userClient.CreateSnapshot(ctx, sb2Op.SandboxID, protocol.SnapshotCreateRequest{Name: "small-10"}, "snap-10-key")
	if err != nil {
		t.Fatal(err)
	}

	if err := a.sync(ctx); err != nil {
		t.Fatal(err)
	}
	refreshStop := make(chan struct{})
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-refreshStop:
				return
			case <-tk.C:
				a.mu.Lock()
				a.refreshed = time.Now()
				a.mu.Unlock()
			}
		}
	}()
	reconcileErr := a.reconcile(ctx)
	close(refreshStop)
	if reconcileErr != nil {
		t.Fatal(reconcileErr)
	}
	// Verify pending results are compact (each well below 4 KiB) even for 6,100 chunks!
	if len(a.pending) < 2 {
		t.Fatalf("expected 2 pending results before restart replay, got %d", len(a.pending))
	}
	for opID, res := range a.pending {
		raw, _ := json.Marshal(res)
		if len(raw) > maxSnapshotOperationResultBytes {
			t.Fatalf("pending result %s exceeded %d bytes: %d", opID, maxSnapshotOperationResultBytes, len(raw))
		}
	}

	// Simulate restart: construct fresh agent loading the persisted journal from disk,
	// re-queueing finished results from journal, and syncing them to control plane!
	restarted := h.newAgent(t, rt)
	for opID, saved := range restarted.journal.Operations {
		if saved.Result != nil {
			restarted.pending[opID] = *saved.Result
		}
	}
	if err := restarted.sync(ctx); err != nil {
		t.Fatalf("restarted agent replay sync failed: %v", err)
	}

	snap1, err := h.userClient.GetSnapshot(ctx, s1Resp.SnapshotID)
	if err != nil || snap1.State != protocol.SnapshotStateReady || snap1.ChunkCount != totalChunks {
		t.Fatalf("large snapshot not ready with %d chunks: %+v err=%v", totalChunks, snap1, err)
	}
	snap2, err := h.userClient.GetSnapshot(ctx, s2Resp.SnapshotID)
	if err != nil || snap2.State != protocol.SnapshotStateReady || snap2.ChunkCount != 10 {
		t.Fatalf("second replayed snapshot not ready: %+v err=%v", snap2, err)
	}

	// Now restore the 6,100-chunk snapshot onto a new sandbox (requires 24+ paginated GET ?chunks=1 calls)!
	var restoreOp protocol.Operation
	restoreSpec := protocol.Sandbox{
		Name: "big-dst", NodeID: h.nodeID, Runtime: "linux-firecracker", FromSnapshotID: snap1.SnapshotID,
		Environment: protocol.Environment{ID: h.amdRecipe.ID, Arch: h.amdRecipe.Arch, Image: h.amdRecipe.Image, ImageSHA256: h.amdRecipe.ImageSHA256, Kernel: h.amdRecipe.Kernel, KernelSHA256: h.amdRecipe.KernelSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", restoreSpec, &restoreOp, "restore-6100-key"); err != nil {
		t.Fatal(err)
	}
	step(restarted)

	dstDir := rt.dirFor(restoreOp.SandboxID)
	// Spot-check start, middle, and end files after paginated 6,100-chunk restore + canonical verification!
	for _, idx := range []int{0, 255, 256, 3000, 6099} {
		p := filepath.Join(dstDir, fmt.Sprintf("b%02d", idx/100), fmt.Sprintf("f%04d.txt", idx))
		got, err := os.ReadFile(p)
		want := fmt.Sprintf("unique-chunk-payload-%06d-hybridbox", idx)
		if err != nil || string(got) != want {
			t.Fatalf("restored file %d mismatch: got=%q want=%q err=%v", idx, string(got), want, err)
		}
	}
}

type silentDropRuntime struct {
	*workspaceMockRuntime
	dropPath string
}

func (r *silentDropRuntime) ImportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	filtered := make([]protocol.SnapshotEntry, 0, len(entries))
	for _, e := range entries {
		if e.Path == r.dropPath {
			continue // silently drop file and still return nil!
		}
		filtered = append(filtered, e)
	}
	return r.workspaceMockRuntime.ImportWorkspaceTree(ctx, sb, filtered, open)
}

func TestAgentRestoreFailsClosedWhenRuntimeDropsFile(t *testing.T) {
	// P1-5: If runtime ImportWorkspaceTree silently omits a file and returns nil,
	// post-write canonical tree verification MUST fail, journal RestoredFrom MUST stay
	// unset, and control plane MUST NOT receive restore confirmation!
	ctx := context.Background()
	h := startE2EHarness(t)
	baseRT := newWorkspaceMockRuntime(filepath.Join(t.TempDir(), "workspaces"))
	rt := &silentDropRuntime{workspaceMockRuntime: baseRT, dropPath: "important.txt"}
	a := h.newAgent(t, rt)
	step := func() {
		t.Helper()
		if err := a.sync(ctx); err != nil {
			t.Fatalf("sync: %v", err)
		}
		if err := a.reconcile(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if err := a.sync(ctx); err != nil {
			t.Fatalf("post-sync: %v", err)
		}
	}
	step()

	var srcOp protocol.Operation
	srcSpec := protocol.Sandbox{
		Name: "src-drop", NodeID: h.nodeID, Runtime: "mac-vz",
		Environment: protocol.Environment{ID: h.armRecipe.ID, Arch: h.armRecipe.Arch, Image: h.armRecipe.Image, ImageSHA256: h.armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", srcSpec, &srcOp, "src-drop-1"); err != nil {
		t.Fatal(err)
	}
	step()

	srcDir := baseRT.dirFor(srcOp.SandboxID)
	_ = os.WriteFile(filepath.Join(srcDir, "important.txt"), []byte("must-not-be-dropped"), 0644)
	_ = os.WriteFile(filepath.Join(srcDir, "other.txt"), []byte("present"), 0644)

	snapResp, err := h.userClient.CreateSnapshot(ctx, srcOp.SandboxID, protocol.SnapshotCreateRequest{Name: "verify-src"}, "snap-drop-1")
	if err != nil {
		t.Fatal(err)
	}
	step()

	var dstOp protocol.Operation
	dstSpec := protocol.Sandbox{
		Name: "dst-drop", NodeID: h.nodeID, Runtime: "mac-vz", FromSnapshotID: snapResp.SnapshotID,
		Environment: protocol.Environment{ID: h.armRecipe.ID, Arch: h.armRecipe.Arch, Image: h.armRecipe.Image, ImageSHA256: h.armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", dstSpec, &dstOp, "dst-drop-1"); err != nil {
		t.Fatal(err)
	}
	step()

	// Journal MUST NOT record RestoredFrom!
	if got := a.journal.Sandboxes[dstOp.SandboxID].RestoredFrom; got != "" {
		t.Fatalf("RestoredFrom was persisted despite dropped file: %q", got)
	}
	// Operation MUST be failed on control plane!
	var finalOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodGet, "/v1/operations/"+dstOp.ID, nil, &finalOp, ""); err != nil {
		t.Fatal(err)
	}
	if finalOp.State != "failed" {
		t.Fatalf("expected restore operation to fail when runtime dropped file, got state=%s err=%q", finalOp.State, finalOp.Error)
	}
}

type guestFrameStreamRuntime struct {
	*workspaceMockRuntime
}

func (r *guestFrameStreamRuntime) ExportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	var buf bytes.Buffer
	if err := guest.ExportWorkspaceDir(ctx, r.dirFor(sb.ID), &buf); err != nil {
		return err
	}
	return snapshot.ReadFrameStream(ctx, bytes.NewReader(buf.Bytes()), snapshot.DefaultTreeLimits(), emit)
}

func (r *guestFrameStreamRuntime) ImportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	var buf bytes.Buffer
	if err := snapshot.WriteFrameStream(ctx, &buf, entries, open); err != nil {
		return err
	}
	return guest.ImportWorkspaceDir(ctx, r.dirFor(sb.ID), bytes.NewReader(buf.Bytes()), false)
}

func TestEndToEndRealFrameStreamGuestExportImport(t *testing.T) {
	// P2-7: End-to-end agent + control plane test exercising real wire frame serialization
	// (snapshot.WriteFrameStream/ReadFrameStream) and real guest two-phase swap import/export
	// (guest.ExportWorkspaceDir/ImportWorkspaceDir) + post-write canonical verification!
	ctx := context.Background()
	h := startE2EHarness(t)
	baseRT := newWorkspaceMockRuntime(filepath.Join(t.TempDir(), "workspaces"))
	rt := &guestFrameStreamRuntime{workspaceMockRuntime: baseRT}
	a := h.newAgent(t, rt)
	step := func() {
		t.Helper()
		if err := a.sync(ctx); err != nil {
			t.Fatalf("sync: %v", err)
		}
		if err := a.reconcile(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if err := a.sync(ctx); err != nil {
			t.Fatalf("post-sync: %v", err)
		}
	}
	step()

	var srcOp protocol.Operation
	srcSpec := protocol.Sandbox{
		Name: "guest-src", NodeID: h.nodeID, Runtime: "mac-vz",
		Environment: protocol.Environment{ID: h.armRecipe.ID, Arch: h.armRecipe.Arch, Image: h.armRecipe.Image, ImageSHA256: h.armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", srcSpec, &srcOp, "gsrc-idem-1"); err != nil {
		t.Fatal(err)
	}
	step()

	srcDir := baseRT.dirFor(srcOp.SandboxID)
	_ = os.MkdirAll(filepath.Join(srcDir, "nested"), 0750)
	_ = os.WriteFile(filepath.Join(srcDir, "nested", "data.bin"), bytes.Repeat([]byte("frame-stream-"), 4096), 0640)
	_ = os.Symlink("data.bin", filepath.Join(srcDir, "nested", "alias"))

	snapResp, err := h.userClient.CreateSnapshot(ctx, srcOp.SandboxID, protocol.SnapshotCreateRequest{Name: "guest-frame"}, "gsnap-idem-1")
	if err != nil {
		t.Fatal(err)
	}
	step()

	snap, err := h.userClient.GetSnapshot(ctx, snapResp.SnapshotID)
	if err != nil || snap.State != protocol.SnapshotStateReady {
		t.Fatalf("guest-frame snapshot not ready: %+v err=%v", snap, err)
	}

	var dstOp protocol.Operation
	dstSpec := protocol.Sandbox{
		Name: "guest-dst", NodeID: h.nodeID, Runtime: "linux-firecracker", FromSnapshotID: snap.SnapshotID,
		Environment: protocol.Environment{ID: h.amdRecipe.ID, Arch: h.amdRecipe.Arch, Image: h.amdRecipe.Image, ImageSHA256: h.amdRecipe.ImageSHA256, Kernel: h.amdRecipe.Kernel, KernelSHA256: h.amdRecipe.KernelSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", dstSpec, &dstOp, "gdst-idem-1"); err != nil {
		t.Fatal(err)
	}
	step()

	dstDir := baseRT.dirFor(dstOp.SandboxID)
	gotData, err := os.ReadFile(filepath.Join(dstDir, "nested", "data.bin"))
	if err != nil || !bytes.Equal(gotData, bytes.Repeat([]byte("frame-stream-"), 4096)) {
		t.Fatalf("guest-frame restored data mismatch: err=%v len=%d", err, len(gotData))
	}
	link, err := os.Readlink(filepath.Join(dstDir, "nested", "alias"))
	if err != nil || link != "data.bin" {
		t.Fatalf("guest-frame restored symlink mismatch: %q %v", link, err)
	}
}
