package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// P2-5: Assert positive restore terminal state, journal RestoredFrom, and control-plane restoreConfirmed (pin released).
	var finalRestoreOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodGet, "/v1/operations/"+restoreOp.ID, nil, &finalRestoreOp, ""); err != nil {
		t.Fatal(err)
	}
	if finalRestoreOp.State != "succeeded" {
		t.Fatalf("6100-chunk restore operation state=%s err=%q want succeeded", finalRestoreOp.State, finalRestoreOp.Error)
	}
	if got := restarted.journal.Sandboxes[restoreOp.SandboxID].RestoredFrom; got != snap1.SnapshotID {
		t.Fatalf("journal RestoredFrom=%q want %q", got, snap1.SnapshotID)
	}
	// P2-5: Verify real control-plane restoreConfirmed(db, b) via stop -> start lifecycle cycle
	// (lifecycle.go:437 rejects start with 409 unless restore-confirmed[WorkDiskID] == FromSnapshotID),
	// plus verify restore pin released so DELETE snap1 succeeds!
	findBox := func(id string) protocol.Sandbox {
		t.Helper()
		var list []protocol.Sandbox
		if err := h.userClient.Do(ctx, http.MethodGet, "/v1/sandboxes", nil, &list, ""); err != nil {
			t.Fatal(err)
		}
		for _, sb := range list {
			if sb.ID == id {
				return sb
			}
		}
		t.Fatalf("sandbox %s not found in GET /v1/sandboxes", id)
		return protocol.Sandbox{}
	}
	restoredBox := findBox(restoreOp.SandboxID)
	var stopOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes/"+restoreOp.SandboxID+"/actions", protocol.ActionRequest{
		Action:           "stop",
		ExpectedRevision: restoredBox.Revision,
	}, &stopOp, "stop-big-dst-1"); err != nil {
		t.Fatalf("stop restored sandbox failed: %v", err)
	}
	step(restarted)
	restoredBox = findBox(restoreOp.SandboxID)
	var startOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes/"+restoreOp.SandboxID+"/actions", protocol.ActionRequest{
		Action:           "start",
		ExpectedRevision: restoredBox.Revision,
	}, &startOp, "start-big-dst-1"); err != nil {
		t.Fatalf("start after stop failed (restoreConfirmed must be true!): %v", err)
	}
	step(restarted)
	restoredBox = findBox(restoreOp.SandboxID)
	if restoredBox.Observed != "running" || restoredBox.Readiness != "ready" {
		t.Fatalf("restarted restored sandbox not running/ready: %+v", restoredBox)
	}
	if deleted, err := h.userClient.DeleteSnapshot(ctx, snap1.SnapshotID); err != nil || deleted.State != protocol.SnapshotStateDeleting {
		t.Fatalf("expected restore pin released after restoreConfirmed so DELETE snap1 succeeds, got %+v err=%v", deleted, err)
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
	// P1-5: Include Unix epoch ModTimeNS == 0 entries (file, dir, symlink) in real frame E2E!
	_ = os.MkdirAll(filepath.Join(srcDir, "epoch"), 0755)
	_ = os.WriteFile(filepath.Join(srcDir, "epoch", "zero.bin"), []byte("epoch-zero-repro"), 0644)
	_ = os.Symlink("zero.bin", filepath.Join(srcDir, "epoch", "zlink"))
	epoch := time.Unix(0, 0).UTC()
	_ = os.Chtimes(filepath.Join(srcDir, "epoch", "zero.bin"), epoch, epoch)
	_ = os.Chtimes(filepath.Join(srcDir, "epoch"), epoch, epoch)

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
	stZero, err := os.Lstat(filepath.Join(dstDir, "epoch", "zero.bin"))
	if err != nil || stZero.ModTime().UTC().UnixNano() != 0 {
		t.Fatalf("epoch-zero file mtime mismatch: err=%v ns=%d", err, stZero.ModTime().UTC().UnixNano())
	}
	stZeroDir, err := os.Lstat(filepath.Join(dstDir, "epoch"))
	if err != nil || stZeroDir.ModTime().UTC().UnixNano() != 0 {
		t.Fatalf("epoch-zero dir mtime mismatch: err=%v ns=%d", err, stZeroDir.ModTime().UTC().UnixNano())
	}
	// P2-5: Assert positive restore terminal state, journal RestoredFrom, and control-plane restoreConfirmed (pin released).
	var finalOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodGet, "/v1/operations/"+dstOp.ID, nil, &finalOp, ""); err != nil {
		t.Fatal(err)
	}
	if finalOp.State != "succeeded" {
		t.Fatalf("guest-frame restore op state=%s err=%q want succeeded", finalOp.State, finalOp.Error)
	}
	if got := a.journal.Sandboxes[dstOp.SandboxID].RestoredFrom; got != snap.SnapshotID {
		t.Fatalf("guest-frame RestoredFrom=%q want %q", got, snap.SnapshotID)
	}
	// P2-5: Verify real control-plane restoreConfirmed(db, b) via stop -> start lifecycle cycle,
	// plus verify restore pin released so DELETE snap succeeds!
	findGuestBox := func(id string) protocol.Sandbox {
		t.Helper()
		var list []protocol.Sandbox
		if err := h.userClient.Do(ctx, http.MethodGet, "/v1/sandboxes", nil, &list, ""); err != nil {
			t.Fatal(err)
		}
		for _, sb := range list {
			if sb.ID == id {
				return sb
			}
		}
		t.Fatalf("sandbox %s not found in GET /v1/sandboxes", id)
		return protocol.Sandbox{}
	}
	guestBox := findGuestBox(dstOp.SandboxID)
	var gStopOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes/"+dstOp.SandboxID+"/actions", protocol.ActionRequest{
		Action:           "stop",
		ExpectedRevision: guestBox.Revision,
	}, &gStopOp, "stop-guest-dst-1"); err != nil {
		t.Fatalf("stop guest-frame restored sandbox failed: %v", err)
	}
	step()
	guestBox = findGuestBox(dstOp.SandboxID)
	var gStartOp protocol.Operation
	if err := h.userClient.Do(ctx, http.MethodPost, "/v1/sandboxes/"+dstOp.SandboxID+"/actions", protocol.ActionRequest{
		Action:           "start",
		ExpectedRevision: guestBox.Revision,
	}, &gStartOp, "start-guest-dst-1"); err != nil {
		t.Fatalf("start guest-frame restored sandbox failed (restoreConfirmed must be true!): %v", err)
	}
	step()
	guestBox = findGuestBox(dstOp.SandboxID)
	if guestBox.Observed != "running" || guestBox.Readiness != "ready" {
		t.Fatalf("restarted guest-frame sandbox not running/ready: %+v", guestBox)
	}
	if deleted, err := h.userClient.DeleteSnapshot(ctx, snap.SnapshotID); err != nil || deleted.State != protocol.SnapshotStateDeleting {
		t.Fatalf("expected restore pin released after guest-frame restoreConfirmed, got %+v err=%v", deleted, err)
	}
}

type heavyWarmPoolRuntime struct {
	*workspaceMockRuntime
	view protocol.WarmPoolStatus
}

func (r *heavyWarmPoolRuntime) ConfigureWarmPool(context.Context, []protocol.WarmPoolBucket, map[string]protocol.Environment) error {
	return nil
}
func (r *heavyWarmPoolRuntime) ClaimWarmVM(context.Context, protocol.Sandbox) (protocol.RuntimeState, bool, error) {
	return protocol.RuntimeState{}, false, nil
}
func (r *heavyWarmPoolRuntime) WarmPoolStatus(context.Context) protocol.WarmPoolStatus {
	return r.view
}

func TestAgentRestartReplayByteBudgetAndLegacyOversizedMigration(t *testing.T) {
	// P2-1: Verify pre-send exact-wire-bytes Report budgeting handles:
	// (a) legacy >1 MiB inline snapshot result migration on restart,
	// (b) heavy WarmPool status + heavy Workload.Processes observations added AFTER configureM2,
	// (c) continuous new results arriving during multi-round drain (no overflow starvation),
	// (d) every single POST /v1/nodes/self/reports strictly <= reportPayloadBudgetBytes (< 1 MiB)
	//     and ALL results + ALL observations drain completely!
	ctx := context.Background()
	tmp := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var maxReportBytes int
	var reportBodies []int
	receivedResults := map[string]protocol.OperationResult{}
	receivedObs := map[string]protocol.Observation{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/reports":
			raw, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			if len(raw) > 1<<20 {
				http.Error(w, "report exceeds 1 MiB server limit", http.StatusRequestEntityTooLarge)
				return
			}
			var rep protocol.Report
			if err := json.Unmarshal(raw, &rep); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			reportBodies = append(reportBodies, len(raw))
			if len(raw) > maxReportBytes {
				maxReportBytes = len(raw)
			}
			for _, res := range rep.Results {
				receivedResults[res.OperationID] = res
			}
			for _, obs := range rep.Observations {
				receivedObs[obs.SandboxID] = obs
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/nodes/self/commands"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.Desired{
				GrantPublicKey: base64.StdEncoding.EncodeToString(pub),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caFile := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	nodeClient, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-replay"})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()

	// Seed a persisted journal containing 1 legacy >1 MiB inline snapshot result + 120 normal results.
	jdir := filepath.Join(tmp, "journal")
	_ = os.MkdirAll(jdir, 0700)
	j := journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}

	legacyChunks := make([]protocol.SnapshotChunkRef, 4500)
	for i := range legacyChunks {
		d := fmt.Sprintf("%064x", i+1)
		legacyChunks[i] = protocol.SnapshotChunkRef{
			ChunkKey:     "chunks/legacy/" + d,
			CipherSHA256: d,
			PlainSHA256:  d,
			SizeBytes:    1024,
		}
	}
	legacyRes := protocol.OperationResult{
		OperationID: "op-legacy-oversized",
		State:       "succeeded",
		Snapshot: &protocol.SnapshotOperationResult{
			SnapshotID:      "snap-legacy",
			ManifestSHA256:  strings.Repeat("a", 64),
			PlainTreeSHA256: strings.Repeat("b", 64),
			LogicalBytes:    int64(len(legacyChunks)) * 1024,
			StoredBytes:     int64(len(legacyChunks)) * 1024,
			ChunkCount:      len(legacyChunks),
			Chunks:          legacyChunks,
		},
	}
	legacyRaw, _ := json.Marshal(legacyRes)
	if len(legacyRaw) <= 1<<20 {
		t.Fatalf("expected legacy result > 1 MiB, got %d bytes", len(legacyRaw))
	}
	j.Operations["op-legacy-oversized"] = savedOperation{Result: &legacyRes}

	for i := 0; i < 120; i++ {
		opID := fmt.Sprintf("op-replay-%03d", i)
		r := protocol.OperationResult{
			OperationID: opID,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: fmt.Sprintf("sbx-%03d", i), State: "running", Ready: true, BootID: "boot-r"},
		}
		j.Operations[opID] = savedOperation{Result: &r}
	}
	if err := j.save(jdir); err != nil {
		t.Fatal(err)
	}

	origBudget := reportPayloadBudgetBytes
	reportPayloadBudgetBytes = 48 << 10 // tight 48 KiB budget to exercise WarmPool + heavy obs + continuous new results!
	t.Cleanup(func() { reportPayloadBudgetBytes = origBudget })

	loadedJ, err := loadJournal(jdir)
	if err != nil {
		t.Fatal(err)
	}
	// Substantial WarmPool status populated AFTER agent.go snapshots pending/observations!
	buckets := make([]protocol.WarmPoolBucketStatus, 80)
	for i := range buckets {
		buckets[i] = protocol.WarmPoolBucketStatus{
			WarmPoolBucket: protocol.WarmPoolBucket{
				Environment: fmt.Sprintf("env-prod-image-%03d", i),
				VCPU:        2,
				MemoryMiB:   2048,
				DiskGiB:     4,
				Target:      4,
			},
			Ready:   3,
			Warming: 1,
		}
	}
	rt := &heavyWarmPoolRuntime{
		workspaceMockRuntime: newWorkspaceMockRuntime(filepath.Join(tmp, "workspaces")),
		view:                 protocol.WarmPoolStatus{Buckets: buckets},
	}
	a := &agent{
		cfg:          Config{StateDir: tmp, RuntimeStateDir: filepath.Join(tmp, "rt"), Client: client.Config{URL: srv.URL, Project: "poc", NodeID: "node-replay"}},
		control:      nodeClient,
		runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
		public:       pub,
		journal:      loadedJ,
		journalDir:   jdir,
		local:        map[string]observed{},
		pending:      map[string]protocol.OperationResult{},
		observations: map[string]protocol.Observation{},
		forwards:     map[string]*storage.ForwardSet{},
		forwardBoot:  map[string]string{},
		prepared:     map[string]string{},
		runContext:   ctx,
	}
	for opID, saved := range a.journal.Operations {
		if saved.Result != nil {
			a.pending[opID] = *saved.Result
		}
	}
	if err := a.configureM2(ctx); err != nil {
		t.Fatalf("configureM2 failed on legacy oversized journal: %v", err)
	}

	// Verify legacy oversized record was migrated on disk and in memory!
	reloaded, err := loadJournal(jdir)
	if err != nil {
		t.Fatal(err)
	}
	mig := reloaded.Operations["op-legacy-oversized"].Result
	if mig == nil || mig.State != "failed" || mig.Error != "SnapshotResultMigrationRequired" || mig.Snapshot != nil {
		t.Fatalf("legacy oversized result not migrated cleanly: %+v", mig)
	}

	// P2-1: Add 60 HEAVY observations with Workload.Processes AFTER configureM2!
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("sbx-heavy-obs-%03d", i)
		procs := make([]protocol.ProcessObservation, 12)
		for p := range procs {
			procs[p] = protocol.ProcessObservation{
				ID:       fmt.Sprintf("proc-%03d-%02d", i, p),
				Revision: 1,
				Status: protocol.ProcessStatus{
					ID:        fmt.Sprintf("proc-%03d-%02d", i, p),
					SandboxID: id,
					Name:      fmt.Sprintf("worker-%02d", p),
					PID:       1000 + p,
					Desired:   "running",
					State:     "running",
					Reason:    strings.Repeat("d", 64),
				},
			}
		}
		a.observations[id] = protocol.Observation{
			SandboxID: id,
			Runtime:   protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: "boot-obs"},
			Workload:  &protocol.WorkloadObservation{Processes: procs},
		}
	}

	// Drain all results + observations via real sync() calls while injecting 20 NEW results
	// during the first 2 rounds (proving continuous arrivals never starve overflow!).
	rounds := 0
	for (a.pendingTotalCount() > 0 || a.observationsTotalCount() > 0) && rounds < 40 {
		if rounds == 1 || rounds == 2 {
			a.mu.Lock()
			for k := 0; k < 10; k++ {
				opID := fmt.Sprintf("op-cont-r%d-%02d", rounds, k)
				a.pending[opID] = protocol.OperationResult{
					OperationID: opID,
					State:       "succeeded",
					Runtime:     protocol.RuntimeState{ID: fmt.Sprintf("sbx-c-%d-%02d", rounds, k), State: "running", Ready: true, BootID: "boot-c"},
				}
			}
			a.mu.Unlock()
		}
		if err := a.sync(ctx); err != nil {
			t.Fatalf("sync round %d failed (must not 4xx on report size): %v", rounds, err)
		}
		rounds++
	}
	if a.pendingTotalCount() != 0 || a.observationsTotalCount() != 0 {
		t.Fatalf("failed to drain within %d rounds; pending=%d obs=%d", rounds, a.pendingTotalCount(), a.observationsTotalCount())
	}
	if rounds < 4 {
		t.Fatalf("expected multi-round byte-budgeted drain, completed in only %d rounds", rounds)
	}
	mu.Lock()
	defer mu.Unlock()
	if maxReportBytes > reportPayloadBudgetBytes {
		t.Fatalf("report body %d exceeded byte budget %d (bodies=%v)", maxReportBytes, reportPayloadBudgetBytes, reportBodies)
	}
	if len(receivedResults) != 141 {
		t.Fatalf("received %d distinct operation results want 141 (121 initial + 20 continuous)", len(receivedResults))
	}
	if len(receivedObs) != 60 {
		t.Fatalf("received %d distinct heavy observations want 60", len(receivedObs))
	}
	if got := receivedResults["op-legacy-oversized"]; got.State != "failed" || got.Error != "SnapshotResultMigrationRequired" {
		t.Fatalf("migrated legacy result reported unexpectedly: %+v", got)
	}
}

type trackingCloseIdleRT struct {
	base       http.RoundTripper
	closeCount atomic.Int64
}

func (t *trackingCloseIdleRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(req)
}

func (t *trackingCloseIdleRT) CloseIdleConnections() {
	t.closeCount.Add(1)
	if ci, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

func TestAgentReportBudgetTransportForwardsCloseIdleConnectionsAndCertRenewal(t *testing.T) {
	// P1-3 & P2-4:
	// (a) Tracking RoundTripper proves Client.Close() forwards CloseIdleConnections()
	//     through reportBudgetRoundTripper WITHOUT clearing queued report overflow!
	// (b) Real keep-alive mTLS server proves that after atomically replacing the device
	//     cert on disk and calling nodeClient.Close() (as maintainIdentity does on cert
	//     renewal), the next request establishes a new TLS handshake presenting the new
	//     device certificate serial without breaking keep-alive!
	tmp := t.TempDir()

	// Create test CA + server cert + two device client certs (serial 101 and 202).
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-device-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	devPub, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devKeyDER, err := x509.MarshalPKCS8PrivateKey(devPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "device.key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: devKeyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	issueDevCert := func(serial int64) []byte {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "node-renew-1"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, devPub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	certFile := filepath.Join(tmp, "device.crt")
	if err := os.WriteFile(certFile, issueDevCert(101), 0600); err != nil {
		t.Fatal(err)
	}

	var seenMu sync.Mutex
	var seenSerials []int64
	var seenRemotes []string
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		seenMu.Lock()
		seenSerials = append(seenSerials, r.TLS.PeerCertificates[0].SerialNumber.Int64())
		seenRemotes = append(seenRemotes, r.RemoteAddr)
		seenMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLSCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()

	nodeClient, err := client.New(client.Config{
		URL:      srv.URL,
		CAFile:   caFile,
		CertFile: certFile,
		KeyFile:  keyFile,
		Project:  "poc",
		NodeID:   "node-renew-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()

	// Wrap underlying Transport with trackingCloseIdleRT BEFORE installing reportBudgetRoundTripper!
	var tracker *trackingCloseIdleRT
	nodeClient.WrapTransport(func(base http.RoundTripper) http.RoundTripper {
		tracker = &trackingCloseIdleRT{base: base}
		return tracker
	})
	a := &agent{control: nodeClient}
	a.installReportBudgetTransport()
	// Seed an overflow item to prove CloseIdleConnections never wipes overflow queues (P2-4).
	rbt := a.reportBudgetTransport()
	if rbt == nil {
		t.Fatal("reportBudgetRoundTripper not installed")
	}
	rbt.mu.Lock()
	rbt.pendingOverflow["op-keep-across-renew"] = protocol.OperationResult{OperationID: "op-keep-across-renew", State: "succeeded"}
	rbt.mu.Unlock()

	ctx := context.Background()
	// Request 1 & 2 reuse keep-alive TLS connection with Cert #1 (serial=101).
	if err := nodeClient.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", protocol.Report{}, nil, ""); err != nil {
		t.Fatalf("req 1 failed: %v", err)
	}
	if err := nodeClient.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", protocol.Report{}, nil, ""); err != nil {
		t.Fatalf("req 2 failed: %v", err)
	}

	// Atomically renew device cert on disk to serial 202 and call nodeClient.Close()!
	tmpCert := certFile + ".new"
	if err := os.WriteFile(tmpCert, issueDevCert(202), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpCert, certFile); err != nil {
		t.Fatal(err)
	}
	rbt.mu.Lock()
	rbt.pendingOverflow["op-keep-2"] = protocol.OperationResult{OperationID: "op-keep-2", State: "succeeded"}
	rbt.mu.Unlock()

	nodeClient.Close()
	if tracker.closeCount.Load() != 1 {
		t.Fatalf("CloseIdleConnections not forwarded to underlying transport: count=%d want 1", tracker.closeCount.Load())
	}
	rbt.mu.Lock()
	_, preserved := rbt.pendingOverflow["op-keep-2"]
	rbt.mu.Unlock()
	if !preserved {
		t.Fatal("CloseIdleConnections wrongly cleared pendingOverflow queue!")
	}

	// Request 3 MUST open a fresh TLS connection presenting Cert #2 (serial=202)!
	if err := nodeClient.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", protocol.Report{}, nil, ""); err != nil {
		t.Fatalf("req 3 after cert renewal failed: %v", err)
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	if len(seenSerials) != 3 {
		t.Fatalf("expected 3 requests, got %v", seenSerials)
	}
	if seenSerials[0] != 101 || seenSerials[1] != 101 {
		t.Fatalf("expected first 2 requests to use cert 101, got %v", seenSerials)
	}
	if seenRemotes[0] != seenRemotes[1] {
		t.Fatalf("expected req 1 & 2 to share keep-alive connection, got %v", seenRemotes)
	}
	if seenSerials[2] != 202 {
		t.Fatalf("req 3 after CloseIdleConnections reused stale cert %d want 202 (remotes=%v)", seenSerials[2], seenRemotes)
	}
	if seenRemotes[2] == seenRemotes[1] {
		t.Fatalf("req 3 reused old TCP connection %s instead of fresh handshake", seenRemotes[2])
	}
}

func TestAgentReportBudgetFairCursorRotationUnderContinuousObsRefresh(t *testing.T) {
	// P2-2: When ALL 60 observations regenerate on EVERY sync tick and their combined
	// size continuously exceeds reportPayloadBudgetBytes, fair cursor rotation MUST
	// deliver up-to-date observations for EVERY sandbox (including tail sbx-obs-059!)
	// within bounded rounds while keeping every wire payload <= budget.
	ctx := context.Background()
	tmp := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var maxBytes int
	latestGen := map[string]int64{}
	deliveryCount := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/reports":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
			var rep protocol.Report
			if err := json.Unmarshal(raw, &rep); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			if len(raw) > maxBytes {
				maxBytes = len(raw)
			}
			for _, obs := range rep.Observations {
				deliveryCount[obs.SandboxID]++
				if obs.Generation > latestGen[obs.SandboxID] {
					latestGen[obs.SandboxID] = obs.Generation
				}
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/nodes/self/commands"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.Desired{GrantPublicKey: base64.StdEncoding.EncodeToString(pub)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	nodeClient, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-fair"})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()

	origBudget := reportPayloadBudgetBytes
	reportPayloadBudgetBytes = 20 << 10 // tight 20 KiB budget so only ~10 heavy obs fit per round!
	t.Cleanup(func() { reportPayloadBudgetBytes = origBudget })

	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "ws"))
	a := &agent{
		cfg:          Config{StateDir: tmp, RuntimeStateDir: filepath.Join(tmp, "rt"), Client: client.Config{URL: srv.URL, Project: "poc", NodeID: "node-fair"}},
		control:      nodeClient,
		runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
		public:       pub,
		journal:      journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
		journalDir:   tmp,
		local:        map[string]observed{},
		pending:      map[string]protocol.OperationResult{},
		observations: map[string]protocol.Observation{},
		forwards:     map[string]*storage.ForwardSet{},
		forwardBoot:  map[string]string{},
		prepared:     map[string]string{},
		runContext:   ctx,
	}
	if err := a.configureM2(ctx); err != nil {
		t.Fatal(err)
	}

	const totalBoxes = 60
	const totalRounds = 18
	for round := int64(1); round <= totalRounds; round++ {
		a.mu.Lock()
		for i := 0; i < totalBoxes; i++ {
			id := fmt.Sprintf("sbx-rot-%03d", i)
			procs := make([]protocol.ProcessObservation, 6)
			for p := range procs {
				procs[p] = protocol.ProcessObservation{
					ID: fmt.Sprintf("p-%03d-%d", i, p),
					Status: protocol.ProcessStatus{
						ID:        fmt.Sprintf("p-%03d-%d", i, p),
						SandboxID: id,
						Name:      "svc",
						State:     "running",
						Reason:    strings.Repeat("x", 64),
					},
				}
			}
			a.observations[id] = protocol.Observation{
				SandboxID:  id,
				Generation: round,
				Runtime:    protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: "boot-fair"},
				Workload:   &protocol.WorkloadObservation{Processes: procs},
			}
		}
		a.mu.Unlock()
		if err := a.sync(ctx); err != nil {
			t.Fatalf("round %d sync failed: %v", round, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if maxBytes > reportPayloadBudgetBytes {
		t.Fatalf("report body %d exceeded budget %d", maxBytes, reportPayloadBudgetBytes)
	}
	for i := 0; i < totalBoxes; i++ {
		id := fmt.Sprintf("sbx-rot-%03d", i)
		gen := latestGen[id]
		cnt := deliveryCount[id]
		if gen == 0 || cnt < 2 {
			t.Fatalf("sandbox %s starved: latestGen=%d deliveryCount=%d across %d rounds", id, gen, cnt, totalRounds)
		}
		if gen < 2 {
			t.Fatalf("sandbox %s only reached generation %d across %d rounds (expected multiple fair turns)", id, gen, totalRounds)
		}
	}
}

func TestAgentReportBudgetBasePayloadGuardAndLifecycleNoLeak(t *testing.T) {
	// P2-3 & P2-4:
	// (a) Base report with huge optional WarmPool exceeding budget trims optional WarmPool to fit!
	// (b) Base report == exact budget with 1 pending result sends base <= budget AND retains
	//     the unsent result in overflow (NEVER falsely acked!).
	// (c) Base report == budget + 1 (no further optional detail to drop) FAILS CLOSED before
	//     sending any HTTP request AND leaves a.pending & overflow completely intact!
	// (d) Lifecycle isolation: repeated agent start/stop, configureM2 failure, and exit with
	//     overflow keep all state per-client (zero process-global registry leaks!).
	baseRep := protocol.Report{
		InstanceID: "inst-guard-1",
		LeaseEpoch: 7,
		Address:    "127.0.0.1:9000",
		PeerKey:    strings.Repeat("p", 64),
		Status: &protocol.NodeStatus{
			Platform:     "linux",
			Arch:         "amd64",
			AgentVersion: "m2-test",
			Phase:        "ready",
			Reason:       strings.Repeat("r", 1500),
		},
	}
	baseRaw, err := json.Marshal(baseRep)
	if err != nil {
		t.Fatal(err)
	}
	exactBaseLen := len(baseRaw)
	if exactBaseLen <= 1024 {
		t.Fatalf("expected base payload > 1024 bytes, got %d", exactBaseLen)
	}
	sampleRes := map[string]protocol.OperationResult{
		"op-1": {OperationID: "op-1", State: "succeeded", Runtime: protocol.RuntimeState{ID: "sbx-1", State: "running", Ready: true}},
	}

	// (a) Huge optional WarmPool pushing base over budget -> WarmPool dropped so report fits <= budget!
	withWarm := baseRep
	stCopy := *baseRep.Status
	buckets := make([]protocol.WarmPoolBucketStatus, 40)
	for i := range buckets {
		buckets[i] = protocol.WarmPoolBucketStatus{
			WarmPoolBucket: protocol.WarmPoolBucket{Environment: fmt.Sprintf("env-%02d", i), VCPU: 2, MemoryMiB: 2048, DiskGiB: 4, Target: 2},
			Ready:          2,
		}
	}
	stCopy.WarmPool = &protocol.WarmPoolStatus{Buckets: buckets}
	withWarm.Status = &stCopy
	outA, rawA, sentResA, _, _, _, err := packReportToBudget(withWarm, sampleRes, nil, exactBaseLen+512, "", "", false)
	if err != nil {
		t.Fatalf("expected optional WarmPool trim to fit budget, got err=%v", err)
	}
	if len(rawA) > exactBaseLen+512 || outA.Status.WarmPool != nil || !sentResA["op-1"] {
		t.Fatalf("unexpected trimmed warmpool result: len=%d warm=%v sent=%v", len(rawA), outA.Status.WarmPool, sentResA)
	}

	// (b) Base == exact budget (0 room for sampleRes): succeeds with len <= budget AND sentRes["op-1"] == false!
	_, rawB, sentResB, _, _, _, err := packReportToBudget(baseRep, sampleRes, nil, exactBaseLen, "", "", false)
	if err != nil {
		t.Fatalf("expected base == budget to succeed cleanly, got err=%v", err)
	}
	if len(rawB) > exactBaseLen {
		t.Fatalf("wire body %d exceeded exact budget %d", len(rawB), exactBaseLen)
	}
	if sentResB["op-1"] {
		t.Fatal("unsent op-1 was falsely marked sent when base == budget!")
	}

	// (c) Base == budget + 1 (cannot shrink further) -> MUST fail closed BEFORE sending over wire!
	_, _, _, _, _, _, errOver := packReportToBudget(baseRep, sampleRes, nil, exactBaseLen-1, "", "", false)
	if errOver == nil {
		t.Fatal("expected base == budget+1 to fail closed, got nil error")
	}

	// Verify RoundTripper also fails closed without hitting server & without deleting a.pending!
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)

	origBudget := reportPayloadBudgetBytes
	reportPayloadBudgetBytes = exactBaseLen - 1
	t.Cleanup(func() { reportPayloadBudgetBytes = origBudget })

	c1, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-guard"})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	ag := &agent{control: c1, pending: map[string]protocol.OperationResult{"op-1": sampleRes["op-1"]}}
	ag.installReportBudgetTransport()
	// Idempotent install must keep the exact same RoundTripper instance.
	rt1 := ag.reportBudgetTransport()
	ag.installReportBudgetTransport()
	if ag.reportBudgetTransport() != rt1 {
		t.Fatal("second installReportBudgetTransport replaced existing wrapper")
	}
	repOver := baseRep
	repOver.Results = []protocol.OperationResult{sampleRes["op-1"]}
	if err := c1.Do(context.Background(), http.MethodPost, "/v1/nodes/self/reports", repOver, nil, ""); err == nil {
		t.Fatal("expected oversized base Report POST to fail closed")
	}
	if hits.Load() != 0 {
		t.Fatalf("oversized base Report was transmitted to server (%d hits)!", hits.Load())
	}
	if len(ag.pending) != 1 {
		t.Fatalf("failed oversized base Report wrongly dropped a.pending")
	}

	// (d) Repeated agent lifecycle (including configureM2 error & exit with overflow) keeps state isolated per client.
	for i := 0; i < 5; i++ {
		ci, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: fmt.Sprintf("node-life-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		ai := &agent{
			cfg:      Config{CoWMode: "invalid-mode"},
			control:  ci,
			runtimes: map[string]protocol.Runtime{},
			journal:  journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
			pending:  map[string]protocol.OperationResult{"op-x": sampleRes["op-1"]},
		}
		if err := ai.configureM2(context.Background()); err == nil {
			t.Fatal("expected configureM2 failure on invalid CoWMode")
		}
		if ai.reportBudgetTransport() == rt1 {
			t.Fatal("distinct client shared reportBudgetRoundTripper")
		}
		ci.Close()
	}
}

func TestAgentReportBudgetSmallLargeSmallNoStarvation(t *testing.T) {
	// P2-2: Verify the [small, large, small] pattern under continuous refresh NEVER starves
	// the middle large item across:
	// (a) Observations queue alone;
	// (b) Results queue alone;
	// (c) Mixed continuous Observations + Results load.
	makeObs := func(id string, gen int64, pad int) protocol.Observation {
		return protocol.Observation{
			SandboxID:  id,
			Generation: gen,
			Runtime:    protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: "boot-sls", Reason: strings.Repeat("o", pad)},
		}
	}
	makeRes := func(id string, pad int) protocol.OperationResult {
		return protocol.OperationResult{
			OperationID: id,
			State:       "succeeded",
			Runtime:     protocol.RuntimeState{ID: "sbx-" + id, State: "running", Ready: true, BootID: "boot-sls", Reason: strings.Repeat("r", pad)},
		}
	}

	baseRep := protocol.Report{InstanceID: "inst-sls", LeaseEpoch: 1}
	baseRaw, _ := json.Marshal(baseRep)
	// Choose sizes: small ~ 400B, large ~ 1100B, avail ~ 1400B ->
	// small+small (~800B) fits, large (~1100B) fits alone, small+large (~1500B) does NOT fit!
	const budget = 1500
	if len(baseRaw)+40+1100 > budget {
		t.Fatalf("unexpected base size %d for budget %d", len(baseRaw), budget)
	}

	// (a) Observations [small, large, small] refreshed every round for 12 rounds.
	obsLastSeen := map[string]int{"obs-a": 0, "obs-b": 0, "obs-c": 0}
	obsMaxGap := map[string]int{}
	obsCount := map[string]int{}
	obsStart := ""
	obsTurn := false
	for round := 1; round <= 12; round++ {
		allObs := map[string]protocol.Observation{
			"obs-a": makeObs("obs-a", int64(round), 250),
			"obs-b": makeObs("obs-b", int64(round), 950),
			"obs-c": makeObs("obs-c", int64(round), 250),
		}
		_, raw, _, sentObs, _, nextObs, err := packReportToBudget(baseRep, nil, allObs, budget, "", obsStart, obsTurn)
		if err != nil {
			t.Fatalf("obs round %d err: %v", round, err)
		}
		if len(raw) > budget {
			t.Fatalf("obs round %d wire len %d > budget %d", round, len(raw), budget)
		}
		for id := range allObs {
			if sentObs[id] {
				gap := round - obsLastSeen[id]
				if gap > obsMaxGap[id] {
					obsMaxGap[id] = gap
				}
				obsLastSeen[id] = round
				obsCount[id]++
			}
		}
		obsStart = nextObs
		obsTurn = !obsTurn
	}
	for _, id := range []string{"obs-a", "obs-b", "obs-c"} {
		if obsCount[id] < 4 || obsMaxGap[id] > 2 {
			t.Fatalf("obs %s starved in [small,large,small]: count=%d maxGap=%d", id, obsCount[id], obsMaxGap[id])
		}
	}

	// (b) Results [small, large, small] refreshed every round for 12 rounds.
	resLastSeen := map[string]int{"op-a": 0, "op-b": 0, "op-c": 0}
	resMaxGap := map[string]int{}
	resCount := map[string]int{}
	resStart := ""
	obsTurn = false
	for round := 1; round <= 12; round++ {
		allRes := map[string]protocol.OperationResult{
			"op-a": makeRes("op-a", 250),
			"op-b": makeRes("op-b", 950),
			"op-c": makeRes("op-c", 250),
		}
		_, raw, sentRes, _, nextRes, _, err := packReportToBudget(baseRep, allRes, nil, budget, resStart, "", obsTurn)
		if err != nil {
			t.Fatalf("res round %d err: %v", round, err)
		}
		if len(raw) > budget {
			t.Fatalf("res round %d wire len %d > budget %d", round, len(raw), budget)
		}
		for id := range allRes {
			if sentRes[id] {
				gap := round - resLastSeen[id]
				if gap > resMaxGap[id] {
					resMaxGap[id] = gap
				}
				resLastSeen[id] = round
				resCount[id]++
			}
		}
		resStart = nextRes
		obsTurn = !obsTurn
	}
	for _, id := range []string{"op-a", "op-b", "op-c"} {
		if resCount[id] < 4 || resMaxGap[id] > 2 {
			t.Fatalf("result %s starved in [small,large,small]: count=%d maxGap=%d", id, resCount[id], resMaxGap[id])
		}
	}

	// (c) Mixed continuous load: BOTH Results [small, large, small] AND Observations [small, large, small]!
	mixResLast := map[string]int{"op-a": 0, "op-b": 0, "op-c": 0}
	mixResGap := map[string]int{}
	mixResCnt := map[string]int{}
	mixObsLast := map[string]int{"obs-a": 0, "obs-b": 0, "obs-c": 0}
	mixObsGap := map[string]int{}
	mixObsCnt := map[string]int{}
	resStart, obsStart = "", ""
	obsTurn = false
	for round := 1; round <= 18; round++ {
		allRes := map[string]protocol.OperationResult{
			"op-a": makeRes("op-a", 250),
			"op-b": makeRes("op-b", 950),
			"op-c": makeRes("op-c", 250),
		}
		allObs := map[string]protocol.Observation{
			"obs-a": makeObs("obs-a", int64(round), 250),
			"obs-b": makeObs("obs-b", int64(round), 950),
			"obs-c": makeObs("obs-c", int64(round), 250),
		}
		_, raw, sentRes, sentObs, nextRes, nextObs, err := packReportToBudget(baseRep, allRes, allObs, budget, resStart, obsStart, obsTurn)
		if err != nil {
			t.Fatalf("mixed round %d err: %v", round, err)
		}
		if len(raw) > budget {
			t.Fatalf("mixed round %d wire len %d > budget %d", round, len(raw), budget)
		}
		for id := range allRes {
			if sentRes[id] {
				if gap := round - mixResLast[id]; gap > mixResGap[id] {
					mixResGap[id] = gap
				}
				mixResLast[id] = round
				mixResCnt[id]++
			}
		}
		for id := range allObs {
			if sentObs[id] {
				if gap := round - mixObsLast[id]; gap > mixObsGap[id] {
					mixObsGap[id] = gap
				}
				mixObsLast[id] = round
				mixObsCnt[id]++
			}
		}
		resStart = nextRes
		obsStart = nextObs
		obsTurn = !obsTurn
	}
	for _, id := range []string{"op-a", "op-b", "op-c"} {
		if mixResCnt[id] < 3 || mixResGap[id] > 6 {
			t.Fatalf("mixed result %s starved: count=%d maxGap=%d", id, mixResCnt[id], mixResGap[id])
		}
	}
	for _, id := range []string{"obs-a", "obs-b", "obs-c"} {
		if mixObsCnt[id] < 3 || mixObsGap[id] > 6 {
			t.Fatalf("mixed obs %s starved: count=%d maxGap=%d", id, mixObsCnt[id], mixObsGap[id])
		}
	}
}

type failingExportRuntime struct {
	*workspaceMockRuntime
	exportErr error
}

func (f *failingExportRuntime) ExportWorkspaceTree(ctx context.Context, b protocol.Sandbox, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	if f.exportErr != nil {
		return f.exportErr
	}
	return f.workspaceMockRuntime.ExportWorkspaceTree(ctx, b, emit)
}

func TestAgentSupersededAttemptDoesNotReportFailureAndPreservesRetry(t *testing.T) {
	// P1-2: Real Agent export error translation & reporting:
	// (a) register_chunks returning 409 snapshot_attempt_superseded -> exportSnapshot returns nil
	//     and enqueues ZERO failed results in a.pending!
	// (b) Genuine non-superseded export failure -> executeSnapshot calls {"action":"fail"} on
	//     sessionURL before returning, and exportSnapshot enqueues failed result in a.pending!
	// (c) Export failure whose {"action":"fail"} returns 409 snapshot_attempt_superseded ->
	//     exportSnapshot treats it as superseded (nil, ZERO failed results queued)!
	ctx := context.Background()
	tmp := t.TempDir()
	dek, err := snapshot.GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32 // 1=register 409 superseded, 2=export err + fail 200, 3=export err + fail 409 superseded
	var registerCalls atomic.Int32
	var failCalls atomic.Int32
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/v1/snapshot-objects/session":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch body["action"] {
			case "open":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"dek_bundle":         snapshot.DEKBundle{Primary: dek},
					"project_scope_hmac": strings.Repeat("a", 64),
					"chunk_prefix":       "snaps",
					"attempt_id":         "att-a",
					"manifest_key":       "snaps/manifests/" + strings.Repeat("a", 64) + "/snap-1/att-a.json",
					"manifest_url": protocol.SnapshotPresignedURL{
						Method:    http.MethodPut,
						URL:       srvURL + "/v1/snapshot-objects/manifest",
						ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
					},
				})
			case "register_chunks":
				registerCalls.Add(1)
				if mode.Load() == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "snapshot_attempt_superseded", Message: "superseded"})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accepted":true}`))
			case "fail":
				failCalls.Add(1)
				if mode.Load() == 3 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "snapshot_attempt_superseded", Message: "superseded"})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"settled": true, "state": "failed", "reason": body["reason"]})
			case "commit":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"settled":true,"state":"succeeded"}`))
			default:
				http.Error(w, "unexpected action", http.StatusBadRequest)
			}
		case r.Method == http.MethodPut && r.URL.Path == "/v1/snapshot-objects/manifest":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)

	newTestAgent := func(rt protocol.Runtime) *agent {
		return &agent{
			cfg: Config{
				StateDir:        tmp,
				RuntimeStateDir: filepath.Join(tmp, "rt"),
				Client:          client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-sup"},
			},
			runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
			journal:      journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
			journalDir:   tmp,
			local:        map[string]observed{},
			pending:      map[string]protocol.OperationResult{},
			observations: map[string]protocol.Observation{},
			forwards:     map[string]*storage.ForwardSet{},
			forwardBoot:  map[string]string{},
			prepared:     map[string]string{},
			runContext:   ctx,
		}
	}
	cmd := protocol.Command{
		Operation: protocol.Operation{ID: "op-sup-1", Action: "snapshot-create", SandboxID: "sbx-sup-1"},
		Sandbox:   protocol.Sandbox{ID: "sbx-sup-1", Project: "poc", Owner: "alice", Environment: protocol.Environment{Arch: "amd64"}},
		Snapshot:  &protocol.Snapshot{SnapshotID: "snap-1", Project: "poc", Owner: "alice", SourceSandboxID: "sbx-sup-1", Arch: "amd64"},
		SnapshotTicket: &protocol.SnapshotTransferTicket{
			ManifestURL: &protocol.SnapshotPresignedURL{Method: http.MethodPut, URL: srvURL + "/v1/snapshot-objects/manifest", ExpiresAt: time.Now().UTC().Add(10 * time.Minute)},
			Chunks: []protocol.SnapshotPresignedURL{{
				ChunkKey:  snapshotSessionChunkKey,
				Method:    http.MethodPut,
				URL:       srvURL + "/v1/snapshot-objects/session",
				ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
			}},
			ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
		},
	}

	stRun := protocol.RuntimeState{ID: "sbx-sup-1", State: "running", Ready: true, BootID: "boot-sup"}
	// (a) register_chunks returns 409 snapshot_attempt_superseded -> nil error, ZERO failed pending!
	mode.Store(1)
	failCalls.Store(0)
	rtOK := newWorkspaceMockRuntime(filepath.Join(tmp, "ws-empty"))
	_ = os.MkdirAll(filepath.Join(tmp, "ws-empty", "sbx-sup-1"), 0755)
	a1 := newTestAgent(rtOK)
	if err := a1.exportSnapshot(ctx, rtOK, cmd, stRun); err != nil {
		t.Fatalf("superseded exportSnapshot returned error: %v", err)
	}
	if len(a1.pending) != 0 {
		t.Fatalf("superseded exportSnapshot wrongly enqueued pending result: %+v", a1.pending)
	}
	if failCalls.Load() != 0 {
		t.Fatalf("superseded register_chunks should not call fail action, got %d", failCalls.Load())
	}
	if registerCalls.Load() != 1 {
		t.Fatalf("expected register_chunks to be called once, got %d", registerCalls.Load())
	}

	// (b) Genuine workspace export failure -> calls {"action":"fail"} AND enqueues failed result!
	mode.Store(2)
	failCalls.Store(0)
	rtFail := &failingExportRuntime{workspaceMockRuntime: rtOK, exportErr: errors.New("disk read I/O error")}
	a2 := newTestAgent(rtFail)
	if err := a2.exportSnapshot(ctx, rtFail, cmd, stRun); err != nil {
		t.Fatalf("non-superseded exportSnapshot should finish cleanly with queued failure, got err=%v", err)
	}
	if failCalls.Load() != 1 {
		t.Fatalf("expected 1 fail action registration for genuine failure, got %d", failCalls.Load())
	}
	res2, ok := a2.pending[cmd.Operation.ID]
	if !ok || res2.State != "failed" {
		t.Fatalf("expected queued failed result for genuine failure, got ok=%v res=%+v", ok, res2)
	}

	// (c) Workspace export failure whose {"action":"fail"} returns 409 snapshot_attempt_superseded ->
	//     suppressed cleanly (ZERO failed result queued)!
	mode.Store(3)
	failCalls.Store(0)
	a3 := newTestAgent(rtFail)
	if err := a3.exportSnapshot(ctx, rtFail, cmd, stRun); err != nil {
		t.Fatalf("superseded-on-fail exportSnapshot returned err=%v", err)
	}
	if failCalls.Load() != 1 {
		t.Fatalf("expected 1 fail action attempt, got %d", failCalls.Load())
	}
	if len(a3.pending) != 0 {
		t.Fatalf("superseded-on-fail wrongly enqueued failed result: %+v", a3.pending)
	}
}

type e2eFixture struct {
	t         *testing.T
	httpSrv   *httptest.Server
	nodeHTTP  *http.Client
	userC     *client.Client
	nodeC     *client.Client
	agent     *agent
	rt        *workspaceMockRuntime
	nodeID    string
	sandboxID string
	certPath  string
	keyPath   string
}

func (f *e2eFixture) reqUser(method, p, idem string, body any) (int, []byte) {
	f.t.Helper()
	var out json.RawMessage
	err := f.userC.Do(context.Background(), method, p, body, &out, idem)
	if err != nil {
		var ae *client.Error
		if errors.As(err, &ae) {
			b, _ := json.Marshal(ae)
			return ae.Status, b
		}
		f.t.Fatalf("reqUser %s %s: %v", method, p, err)
	}
	if method == http.MethodPost && (strings.HasSuffix(p, "/snapshots") || p == "/v1/sandboxes") {
		return http.StatusAccepted, out
	}
	return http.StatusOK, out
}

func (f *e2eFixture) reqNode(method, p string, body any) (int, []byte) {
	f.t.Helper()
	var out json.RawMessage
	err := f.nodeC.Do(context.Background(), method, p, body, &out, "")
	if err != nil {
		var ae *client.Error
		if errors.As(err, &ae) {
			b, _ := json.Marshal(ae)
			return ae.Status, b
		}
		f.t.Fatalf("reqNode %s %s: %v", method, p, err)
	}
	return http.StatusOK, out
}

func newE2EFixture(t *testing.T, tmp string) *e2eFixture {
	t.Helper()
	ctx := context.Background()
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = dev.Handler()
	idp.Start()
	t.Cleanup(idp.Close)

	kekPath := filepath.Join(tmp, "snapshot.kek")
	kekSum := sha256.Sum256([]byte("r6-e2e-kek-secret"))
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
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-r6"}}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled protocol.EnrollmentResponse
	if err := userClient.Do(ctx, http.MethodPost, "/v1/nodes/enroll", protocol.EnrollmentRequest{
		Name:  "node-r6",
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

	nodeClientCfg := client.Config{URL: ts.URL, CAFile: caFile, Project: "poc", NodeID: enrolled.Node.ID, CertFile: certPath, KeyFile: keyPath}
	nodeClient, err := client.New(nodeClientCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nodeClient.Close)

	caPEM, _ := os.ReadFile(caFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	nodeHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}}}}
	t.Cleanup(nodeHTTP.CloseIdleConnections)

	pubKeyBytes, _ := base64.StdEncoding.DecodeString(enrolled.GrantPublicKey)
	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "workspaces"))
	armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}
	jdir := filepath.Join(nodeDir, "journal")
	_ = os.MkdirAll(jdir, 0700)
	j, _ := loadJournal(jdir)
	a := &agent{
		cfg:          Config{StateDir: nodeDir, RuntimeStateDir: filepath.Join(nodeDir, "runtime"), HelperPath: "/bin/helper", Client: nodeClientCfg, CommandTimeout: 30 * time.Second},
		control:      nodeClient,
		recipes:      map[string]protocol.Environment{armRecipe.ID: armRecipe},
		runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
		guest:        func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
		capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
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
	if err := a.configureM2(ctx); err != nil {
		t.Fatal(err)
	}
	step := func() {
		t.Helper()
		if err := a.sync(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	step()
	var createOp protocol.Operation
	srcSpec := protocol.Sandbox{
		Name:        "r6-box",
		NodeID:      enrolled.Node.ID,
		Runtime:     "mac-vz",
		Environment: protocol.Environment{ID: armRecipe.ID, Arch: armRecipe.Arch, Image: armRecipe.Image, ImageSHA256: armRecipe.ImageSHA256},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", srcSpec, &createOp, "r6-box-idem-1"); err != nil {
		t.Fatal(err)
	}
	step()
	return &e2eFixture{
		t:         t,
		httpSrv:   ts,
		nodeHTTP:  nodeHTTP,
		userC:     userClient,
		nodeC:     nodeClient,
		agent:     a,
		rt:        rt,
		nodeID:    enrolled.Node.ID,
		sandboxID: createOp.SandboxID,
		certPath:  certPath,
		keyPath:   keyPath,
	}
}

func TestAgentSnapshotSettlement503RetryAfterRestartAndLostResponseIdempotency(t *testing.T) {
	// P2-1 & P1-2:
	// (a) Second attempt B genuinely fails with "DiskFull", but action="fail" hits HTTP 503
	//     BEFORE DB write -> Agent does NOT freeze an unattributed dead failure in journal,
	//     persists pending settlement on disk -> network recovers & fresh Agent restarts ->
	//     retries action="fail"(attempt_id=B, reason="DiskFull") on fresh poll ticket ->
	//     preserves real "DiskFull", settles ONCE (1 audit), releases pages/reservation/parent pin!
	// (b) action="fail" succeeds in DB on control plane, but HTTP 200 response is dropped ->
	//     Agent restarts & flushes/retries -> idempotent 200 OK, still ONLY 1 audit!
	ctx := context.Background()
	tmp := t.TempDir()

	// Spin up a real control plane wrapped by an intercepting TLS proxy so we can inject
	// (a) pre-write 503 on action="fail" and (b) post-write dropped response (EOF) on action="fail"!
	f := newE2EFixture(t, tmp)
	var failInjectMode atomic.Int32 // 0=normal, 1=return 503 before forwarding fail, 2=forward fail then drop response (502)
	var failIntercepted atomic.Int32
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		isFailAction := r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") && strings.Contains(string(body), `"action":"fail"`)
		if isFailAction {
			mode := failInjectMode.Load()
			if mode == 1 {
				failIntercepted.Add(1)
				failInjectMode.Store(0) // recover network for next attempt!
				http.Error(w, "temporary outage before write", http.StatusServiceUnavailable)
				return
			}
		}
		targetURL := f.httpSrv.URL + r.URL.RequestURI()
		fwd, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for k, vals := range r.Header {
			for _, v := range vals {
				fwd.Header.Add(k, v)
			}
		}
		resp, err := f.nodeHTTP.Do(fwd)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(resp.Body)
		if isFailAction && failInjectMode.Load() == 2 {
			failIntercepted.Add(1)
			failInjectMode.Store(0)
			// DB write ALREADY committed on control plane, simulate lost response (502)!
			http.Error(w, "connection reset after commit", http.StatusBadGateway)
			return
		}
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBytes)
	}))
	defer proxy.Close()

	proxyCA := filepath.Join(tmp, "proxy-ca.pem")
	_ = os.WriteFile(proxyCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0600)

	// Create parent snapshot first so we can verify exportPin release!
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r6-p21-parent", protocol.SnapshotCreateRequest{Name: "p21-parent"})
	if st != http.StatusAccepted {
		t.Fatalf("create parent snap: %d %s", st, string(raw))
	}
	var pCreate struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &pCreate)
	if err := f.agent.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.agent.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.agent.sync(ctx); err != nil {
		t.Fatal(err)
	}
	st, raw = f.reqUser("GET", "/v1/snapshots/"+pCreate.SnapshotID, "", nil)
	var pSnap protocol.Snapshot
	_ = json.Unmarshal(raw, &pSnap)
	if pSnap.State != protocol.SnapshotStateReady {
		t.Fatalf("parent snapshot did not reach ready: %+v", pSnap)
	}

	// Helper to build a fresh Agent instance pointing at proxy + shared journalDir (simulating restart!).
	newRestartedAgent := func(jDir string, rt protocol.Runtime) *agent {
		nc, err := client.New(client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		a := &agent{
			cfg: Config{
				StateDir:        jDir,
				RuntimeStateDir: filepath.Join(jDir, "rt"),
				Client:          client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID},
			},
			control:      nc,
			runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
			public:       f.agent.public,
			journal:      journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
			journalDir:   jDir,
			local:        map[string]observed{},
			pending:      map[string]protocol.OperationResult{},
			observations: map[string]protocol.Observation{},
			forwards:     map[string]*storage.ForwardSet{},
			forwardBoot:  map[string]string{},
			prepared:     map[string]string{},
			runContext:   ctx,
		}
		if err := a.configureM2(ctx); err != nil {
			t.Fatal(err)
		}
		return a
	}

	// (a) Create incremental child snapshot pinning parent; open Attempt A first so Agent runs as Attempt B (AttemptCount == 2)!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r6-p21-child-a", protocol.SnapshotCreateRequest{
		Name:             "child-503-retry",
		ParentSnapshotID: pCreate.SnapshotID,
	})
	if st != http.StatusAccepted {
		t.Fatalf("create child snap: %d %s", st, string(raw))
	}
	var c1 struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &c1)

	pollCommand := func(opID string) protocol.Command {
		t.Helper()
		stP, rawP := f.reqNode("GET", "/v1/nodes/self/commands", nil)
		if stP != 200 {
			t.Fatalf("poll commands: %d %s", stP, string(rawP))
		}
		var des protocol.Desired
		_ = json.Unmarshal(rawP, &des)
		for _, cmd := range des.Commands {
			if cmd.Operation.ID == opID {
				// Rewrite ticket URLs to route through our proxy.
				if cmd.SnapshotTicket != nil {
					for i := range cmd.SnapshotTicket.Chunks {
						u, _ := url.Parse(cmd.SnapshotTicket.Chunks[i].URL)
						pu, _ := url.Parse(proxy.URL)
						u.Scheme, u.Host = pu.Scheme, pu.Host
						cmd.SnapshotTicket.Chunks[i].URL = u.String()
					}
					if cmd.SnapshotTicket.ParentManifestURL != nil {
						u, _ := url.Parse(cmd.SnapshotTicket.ParentManifestURL.URL)
						pu, _ := url.Parse(proxy.URL)
						u.Scheme, u.Host = pu.Scheme, pu.Host
						cmd.SnapshotTicket.ParentManifestURL.URL = u.String()
					}
				}
				return cmd
			}
		}
		t.Fatalf("command %s not found in poll", opID)
		return protocol.Command{}
	}

	// Open Attempt A manually so Attempt B is AttemptCount == 2!
	cmdA := pollCommand(c1.Operation.ID)
	var sessURLA string
	for _, ch := range cmdA.SnapshotTicket.Chunks {
		if ch.ChunkKey == snapshotSessionChunkKey {
			sessURLA = ch.URL
		}
	}
	reqOA, _ := http.NewRequest(http.MethodPut, sessURLA, strings.NewReader(`{"action":"open"}`))
	reqOA.Header.Set("Content-Type", "application/json")
	respOA, err := proxy.Client().Do(reqOA)
	if err != nil || respOA.StatusCode != 200 {
		t.Fatalf("manual open A failed: err=%v resp=%v", err, respOA)
	}
	_ = respOA.Body.Close()

	// Run Agent #1 (Attempt B) with DiskFull failure + pre-write 503 on action="fail"!
	jDir1 := filepath.Join(tmp, "agent-jdir-1")
	rtFail := &failingExportRuntime{workspaceMockRuntime: f.rt, exportErr: errors.New("DiskFull")}
	ag1 := newRestartedAgent(jDir1, rtFail)
	failInjectMode.Store(1)
	failIntercepted.Store(0)
	cmdB1 := pollCommand(c1.Operation.ID)
	stRun := protocol.RuntimeState{ID: f.sandboxID, State: "running", Ready: true, BootID: "boot-e2e"}
	if err := ag1.exportSnapshot(ctx, rtFail, cmdB1, stRun); err != nil {
		t.Fatalf("exportSnapshot on 503 should return nil (retryable), got %v", err)
	}
	if failIntercepted.Load() != 1 {
		t.Fatalf("expected 503 interception on fail action, got %d", failIntercepted.Load())
	}
	// Verify pending settlement persisted on disk AND journal did NOT freeze a dead terminal failure!
	if _, ok := getPendingSnapshotSettlement(jDir1, c1.Operation.ID); !ok {
		t.Fatal("expected pending snapshot settlement persisted after 503")
	}
	if saved, ok := ag1.journal.Operations[c1.Operation.ID]; ok && saved.Result != nil {
		t.Fatalf("journal wrongly froze terminal result on 503: %+v", saved.Result)
	}
	// Operation is still pending on control plane until retry completes.
	st, raw = f.reqUser("GET", "/v1/operations/"+c1.Operation.ID, "", nil)
	var opMid protocol.Operation
	_ = json.Unmarshal(raw, &opMid)
	if opMid.State != "pending" {
		t.Fatalf("expected op still pending after pre-write 503, got %+v", opMid)
	}

	// Also simulate old SessionURL having expired (403) before restart so startup flush
	// preserves the pending record and the fresh poll ticket finishes settling it!
	if rec, ok := getPendingSnapshotSettlement(jDir1, c1.Operation.ID); ok {
		rec.SessionURL = strings.Replace(rec.SessionURL, "sig=", "sig=deadbeef", 1)
		if err := putPendingSnapshotSettlement(jDir1, rec); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate Agent restart with SAME jDir1 after network recovery -> startup flush sees 403
	// on expired saved URL and keeps record -> poll fresh ticket & exportSnapshot settles it!
	ag2 := newRestartedAgent(jDir1, rtFail)
	if _, ok := getPendingSnapshotSettlement(jDir1, c1.Operation.ID); !ok {
		t.Fatal("startup flush wrongly dropped pending settlement on 403 expired URL")
	}
	cmdB2 := pollCommand(c1.Operation.ID)
	if err := ag2.exportSnapshot(ctx, rtFail, cmdB2, stRun); err != nil {
		t.Fatalf("restarted agent retry failed: %v", err)
	}
	// Pending settlement file MUST be cleaned up, op MUST be failed with real "DiskFull", parent pin released!
	if _, ok := getPendingSnapshotSettlement(jDir1, c1.Operation.ID); ok {
		t.Fatal("pending settlement was not cleaned up after successful retry")
	}
	st, raw = f.reqUser("GET", "/v1/operations/"+c1.Operation.ID, "", nil)
	var opDone protocol.Operation
	_ = json.Unmarshal(raw, &opDone)
	if opDone.State != "failed" || opDone.Error != "DiskFull" {
		t.Fatalf("expected failed/DiskFull after restart retry, got %+v", opDone)
	}
	st, raw = f.reqUser("GET", "/v1/snapshots/"+c1.SnapshotID, "", nil)
	var snapDone protocol.Snapshot
	_ = json.Unmarshal(raw, &snapDone)
	if snapDone.State != protocol.SnapshotStateFailed || snapDone.Reason != "DiskFull" {
		t.Fatalf("expected snapshot failed/DiskFull, got %+v", snapDone)
	}

	// (b) Written-then-response-lost (502 after DB commit) -> restart Agent flushes idempotently, STILL 1 audit, parent deletable!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r6-p21-child-b", protocol.SnapshotCreateRequest{
		Name:             "child-lost-resp",
		ParentSnapshotID: pCreate.SnapshotID,
	})
	if st != http.StatusAccepted {
		t.Fatalf("create child2 snap: %d %s", st, string(raw))
	}
	var c2 struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &c2)
	jDir2 := filepath.Join(tmp, "agent-jdir-2")
	ag3 := newRestartedAgent(jDir2, rtFail)
	failInjectMode.Store(2) // forward fail to DB, then drop HTTP 200 response as 502!
	failIntercepted.Store(0)
	cmd2 := pollCommand(c2.Operation.ID)
	if err := ag3.exportSnapshot(ctx, rtFail, cmd2, stRun); err != nil {
		t.Fatalf("exportSnapshot on dropped response should return nil (retryable), got %v", err)
	}
	if failIntercepted.Load() != 1 {
		t.Fatalf("expected response-drop interception, got %d", failIntercepted.Load())
	}
	if _, ok := getPendingSnapshotSettlement(jDir2, c2.Operation.ID); !ok {
		t.Fatal("expected pending settlement retained after dropped response")
	}
	// Restart Agent #4 -> configureM2 runs flushPendingSnapshotSettlements -> idempotent 200 OK & cleans file!
	_ = newRestartedAgent(jDir2, rtFail)
	if _, ok := getPendingSnapshotSettlement(jDir2, c2.Operation.ID); ok {
		t.Fatal("restarted agent startup flush did not clear idempotent pending settlement")
	}
	st, raw = f.reqUser("GET", "/v1/operations/"+c2.Operation.ID, "", nil)
	var op2Done protocol.Operation
	_ = json.Unmarshal(raw, &op2Done)
	if op2Done.State != "failed" || op2Done.Error != "DiskFull" {
		t.Fatalf("expected op2 failed/DiskFull, got %+v", op2Done)
	}
	// Verify parent export pin released -> DELETE parent succeeds (200)!
	st, raw = f.reqUser("DELETE", "/v1/snapshots/"+pCreate.SnapshotID, "", nil)
	if st != http.StatusOK {
		t.Fatalf("parent snapshot still pinned after both retries settled: %d %s", st, string(raw))
	}
}

func TestAgentReportBudgetExactSingleItemBorderlineDrainsCleanly(t *testing.T) {
	// P2-2: Verify exact incremental JSON byte accounting (no fixed +40B overestimate):
	// When budget == EXACT real marshaled length of (baseRep + single large item),
	// triggering overflow via a second small item MUST NOT trap the large item in
	// overflow forever — subsequent heartbeats drain it within 2 rounds and empty overflow!
	ctx := context.Background()
	tmp := t.TempDir()

	baseRep := protocol.Report{
		InstanceID: "inst-exact-1",
		LeaseEpoch: 3,
		Address:    "127.0.0.1:9000",
		PeerKey:    strings.Repeat("k", 64),
		Status: &protocol.NodeStatus{
			Platform:     "linux",
			Arch:         "amd64",
			AgentVersion: "m2-test",
			Phase:        "ready",
		},
	}

	// (a) Results borderline: budget == exact marshaled len(baseRep + [largeRes])!
	smallRes := protocol.OperationResult{
		OperationID: "op-a-small",
		State:       "succeeded",
		Runtime:     protocol.RuntimeState{ID: "sbx-s", State: "running", Ready: true, BootID: "b1"},
	}
	largeRes := protocol.OperationResult{
		OperationID: "op-b-large",
		State:       "succeeded",
		Runtime:     protocol.RuntimeState{ID: "sbx-l", State: "running", Ready: true, BootID: "b2", Reason: strings.Repeat("R", 1400)},
	}
	exactResRep := baseRep
	exactResRep.Results = []protocol.OperationResult{largeRes}
	exactResRaw, err := json.Marshal(exactResRep)
	if err != nil {
		t.Fatal(err)
	}
	resBudget := len(exactResRaw)

	// Test via full reportBudgetRoundTripper over HTTP so overflow queue draining is verified end-to-end!
	var resMu sync.Mutex
	var gotResIDs []string
	resSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > resBudget {
			http.Error(w, "exceeded exact budget", http.StatusRequestEntityTooLarge)
			return
		}
		var rep protocol.Report
		_ = json.Unmarshal(raw, &rep)
		resMu.Lock()
		for _, item := range rep.Results {
			gotResIDs = append(gotResIDs, item.OperationID)
		}
		resMu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer resSrv.Close()
	caRes := filepath.Join(tmp, "ca-res.pem")
	_ = os.WriteFile(caRes, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resSrv.Certificate().Raw}), 0600)
	cRes, err := client.New(client.Config{URL: resSrv.URL, CAFile: caRes, Project: "poc", NodeID: "node-exact-res"})
	if err != nil {
		t.Fatal(err)
	}
	defer cRes.Close()
	origBudget := reportPayloadBudgetBytes
	reportPayloadBudgetBytes = resBudget
	t.Cleanup(func() { reportPayloadBudgetBytes = origBudget })
	agRes := &agent{control: cRes}
	agRes.installReportBudgetTransport()
	rtRes := agRes.reportBudgetTransport()

	// Round 1: send BOTH smallRes + largeRes -> exceeds resBudget -> packs smallRes, queues largeRes in overflow!
	rep1 := baseRep
	rep1.Results = []protocol.OperationResult{smallRes, largeRes}
	if err := cRes.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", rep1, nil, ""); err != nil {
		t.Fatalf("round 1 borderline result POST failed: %v", err)
	}
	// Round 2: empty fresh heartbeat (ONLY overflow largeRes left!) -> MUST send largeRes and empty overflow!
	if err := cRes.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", baseRep, nil, ""); err != nil {
		t.Fatalf("round 2 borderline result drain POST failed: %v", err)
	}
	rtRes.mu.Lock()
	remRes := len(rtRes.pendingOverflow)
	rtRes.mu.Unlock()
	if remRes != 0 {
		t.Fatalf("P2-2: borderline largeRes remained stuck in pendingOverflow (%d remaining)", remRes)
	}
	resMu.Lock()
	foundLargeRes := slices.Contains(gotResIDs, "op-b-large")
	resMu.Unlock()
	if !foundLargeRes {
		t.Fatalf("P2-2: borderline largeRes was never delivered; got=%v", gotResIDs)
	}

	// (b) Observations borderline: budget == exact marshaled len(baseRep + [largeObs])!
	smallObs := protocol.Observation{
		SandboxID:  "sbx-a-small",
		Generation: 1,
		Runtime:    protocol.RuntimeState{ID: "sbx-a-small", State: "running", Ready: true, BootID: "b1"},
	}
	largeObs := protocol.Observation{
		SandboxID:  "sbx-b-large",
		Generation: 1,
		Runtime:    protocol.RuntimeState{ID: "sbx-b-large", State: "running", Ready: true, BootID: "b2", Reason: strings.Repeat("O", 1400)},
	}
	exactObsRep := baseRep
	exactObsRep.Observations = []protocol.Observation{largeObs}
	exactObsRaw, err := json.Marshal(exactObsRep)
	if err != nil {
		t.Fatal(err)
	}
	obsBudget := len(exactObsRaw)
	reportPayloadBudgetBytes = obsBudget

	var obsMu sync.Mutex
	var gotObsIDs []string
	obsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > obsBudget {
			http.Error(w, "exceeded exact obs budget", http.StatusRequestEntityTooLarge)
			return
		}
		var rep protocol.Report
		_ = json.Unmarshal(raw, &rep)
		obsMu.Lock()
		for _, item := range rep.Observations {
			gotObsIDs = append(gotObsIDs, item.SandboxID)
		}
		obsMu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer obsSrv.Close()
	caObs := filepath.Join(tmp, "ca-obs.pem")
	_ = os.WriteFile(caObs, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: obsSrv.Certificate().Raw}), 0600)
	cObs, err := client.New(client.Config{URL: obsSrv.URL, CAFile: caObs, Project: "poc", NodeID: "node-exact-obs"})
	if err != nil {
		t.Fatal(err)
	}
	defer cObs.Close()
	agObs := &agent{control: cObs}
	agObs.installReportBudgetTransport()
	rtObs := agObs.reportBudgetTransport()

	repO1 := baseRep
	repO1.Observations = []protocol.Observation{smallObs, largeObs}
	if err := cObs.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", repO1, nil, ""); err != nil {
		t.Fatalf("round 1 borderline obs POST failed: %v", err)
	}
	if err := cObs.Do(ctx, http.MethodPost, "/v1/nodes/self/reports", baseRep, nil, ""); err != nil {
		t.Fatalf("round 2 borderline obs drain POST failed: %v", err)
	}
	rtObs.mu.Lock()
	remObs := len(rtObs.obsOverflow)
	rtObs.mu.Unlock()
	if remObs != 0 {
		t.Fatalf("P2-2: borderline largeObs remained stuck in obsOverflow (%d remaining)", remObs)
	}
	obsMu.Lock()
	foundLargeObs := slices.Contains(gotObsIDs, "sbx-b-large")
	obsMu.Unlock()
	if !foundLargeObs {
		t.Fatalf("P2-2: borderline largeObs was never delivered; got=%v", gotObsIDs)
	}
}
