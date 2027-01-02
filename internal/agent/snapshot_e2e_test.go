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
	"database/sql"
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
	"github.com/SingularityX-Evolution/hybridbox/internal/testutil/pgtest"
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "src-arm",
		NodeID:        enrolled.Node.ID,
		Runtime:       "mac-vz",
		Environment:   protocol.Environment{ID: armRecipe.ID, Arch: armRecipe.Arch, Image: armRecipe.Image, ImageSHA256: armRecipe.ImageSHA256},
		Resources:     protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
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
		NetworkPolicy:  &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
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

func startE2EHarness(t *testing.T, databaseConfig string) *e2eHarness {
	t.Helper()
	return startE2EHarnessWithQuota(t, databaseConfig, protocol.QuotaSpec{})
}
func startE2EHarnessWithQuota(t *testing.T, databaseConfig string, quota protocol.QuotaSpec) *e2eHarness {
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
	ctrlCfg := control.Config{
		DatabaseConfigFile:    databaseConfig,
		DefaultQuota:          quota,
		StateDir:              filepath.Join(tmp, "control-state"),
		Issuer:                idp.URL,
		ClientID:              "sbx",
		Project:               "poc",
		Members:               map[string]string{"alice": "owner"},
		SnapshotStoreLocalDir: filepath.Join(tmp, "snapshot-objects"),
		SnapshotKEKPath:       kekPath,
	}
	ctrl, err := control.New(ctrlCfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ctrl.Close() })
	ts := httptest.NewUnstartedServer(ctrl.Handler())
	t.Cleanup(ts.Close)
	ts.TLS, err = ctrl.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()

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
	largeSnapshotPaginationAndReplay(t, "")
}

func TestPostgresAgentSnapshotPaginationAndReplay(t *testing.T) {
	largeSnapshotPaginationAndReplay(t, pgtest.New(t))
}

func largeSnapshotPaginationAndReplay(t *testing.T, databaseConfig string) {
	// P1-1: Verify 6,100 unique chunks (>1.5 MiB if inlined into heartbeat JSON)
	// complete cleanly via out-of-band chunk registration, survive simulated agent
	// restart with multiple completed results replayed in one report, and restore
	// cleanly via paginated presigned GET URLs!
	ctx := context.Background()
	h := startE2EHarness(t, databaseConfig)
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "big-src", NodeID: h.nodeID, Runtime: "mac-vz",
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "big-dst", NodeID: h.nodeID, Runtime: "linux-firecracker", FromSnapshotID: snap1.SnapshotID,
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
	h := startE2EHarness(t, "")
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "src-drop", NodeID: h.nodeID, Runtime: "mac-vz",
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "dst-drop", NodeID: h.nodeID, Runtime: "mac-vz", FromSnapshotID: snapResp.SnapshotID,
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
	h := startE2EHarness(t, "")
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "guest-src", NodeID: h.nodeID, Runtime: "mac-vz",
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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "guest-dst", NodeID: h.nodeID, Runtime: "linux-firecracker", FromSnapshotID: snap.SnapshotID,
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
	ctrl      *control.Server
	ctrlCfg   control.Config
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
	caFile    string
	aliceTok  string
}

func (f *e2eFixture) restartControl() {
	f.t.Helper()
	f.httpSrv.Close()
	if err := f.ctrl.Close(); err != nil {
		f.t.Fatalf("close control before restart: %v", err)
	}
	ctrl, err := control.New(f.ctrlCfg)
	if err != nil {
		f.t.Fatalf("restart control: %v", err)
	}
	f.ctrl = ctrl
	ts := httptest.NewUnstartedServer(ctrl.Handler())
	ts.TLS, err = ctrl.TLSConfig()
	if err != nil {
		f.t.Fatalf("restarted control TLSConfig: %v", err)
	}
	ts.StartTLS()
	f.httpSrv = ts

	userClient, err := client.New(client.Config{URL: ts.URL, CAFile: f.caFile, Token: f.aliceTok, Project: "poc"})
	if err != nil {
		f.t.Fatalf("recreate userClient: %v", err)
	}
	f.userC.Close()
	f.userC = userClient

	nodeClient, err := client.New(client.Config{URL: ts.URL, CAFile: f.caFile, Project: "poc", NodeID: f.nodeID, CertFile: f.certPath, KeyFile: f.keyPath})
	if err != nil {
		f.t.Fatalf("recreate nodeClient: %v", err)
	}
	f.nodeC.Close()
	f.nodeC = nodeClient
}

func (f *e2eFixture) auditCount(opID, action string) int {
	f.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.ctrlCfg.StateDir, "control.sqlite")+"?mode=ro")
	if err != nil {
		f.t.Fatalf("open control.sqlite: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=? AND action=?", opID, action).Scan(&n); err != nil {
		f.t.Fatalf("query audit count: %v", err)
	}
	return n
}

func (f *e2eFixture) attemptCount(t *testing.T, opID string) int {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.ctrlCfg.StateDir, "control.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatalf("open control.sqlite: %v", err)
	}
	defer db.Close()
	var raw []byte
	if err := db.QueryRow("SELECT data FROM objects WHERE kind='snapshot-op-attempt' AND id=?", opID).Scan(&raw); err != nil {
		t.Fatalf("query attempt count for %s: %v", opID, err)
	}
	var att struct {
		AttemptCount int `json:"attempt_count"`
	}
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatalf("decode attempt record: %v", err)
	}
	return att.AttemptCount
}

func (f *e2eFixture) settledAttemptID(t *testing.T, opID string) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.ctrlCfg.StateDir, "control.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatalf("open control.sqlite: %v", err)
	}
	defer db.Close()
	var raw []byte
	if err := db.QueryRow("SELECT data FROM objects WHERE kind='snapshot-settlement' AND id=?", opID).Scan(&raw); err != nil {
		t.Fatalf("query settlement for %s: %v", opID, err)
	}
	var s struct {
		AttemptID string `json:"attempt_id"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode settlement record: %v", err)
	}
	return s.AttemptID
}

func (f *e2eFixture) auditCountT(t *testing.T, opID, action string) int {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.ctrlCfg.StateDir, "control.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatalf("open control.sqlite: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM audit WHERE target=? AND action=?", opID, action).Scan(&n); err != nil {
		t.Fatalf("query audit count: %v", err)
	}
	return n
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
	ctrlCfg := control.Config{
		StateDir:              filepath.Join(tmp, "control-state"),
		Issuer:                idp.URL,
		ClientID:              "sbx",
		Project:               "poc",
		Members:               map[string]string{"alice": "owner"},
		SnapshotStoreLocalDir: filepath.Join(tmp, "snapshot-objects"),
		SnapshotKEKPath:       kekPath,
	}
	ctrl, err := control.New(ctrlCfg)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(ctrl.Handler())
	ts.TLS, err = ctrl.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()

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
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "r6-box",
		NodeID:        enrolled.Node.ID,
		Runtime:       "mac-vz",
		Environment:   protocol.Environment{ID: armRecipe.ID, Arch: armRecipe.Arch, Image: armRecipe.Image, ImageSHA256: armRecipe.ImageSHA256},
		Resources:     protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}
	if err := userClient.Do(ctx, http.MethodPost, "/v1/sandboxes", srcSpec, &createOp, "r6-box-idem-1"); err != nil {
		t.Fatal(err)
	}
	step()
	fix := &e2eFixture{
		t:         t,
		ctrl:      ctrl,
		ctrlCfg:   ctrlCfg,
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
		caFile:    caFile,
		aliceTok:  aliceToken,
	}
	t.Cleanup(func() {
		fix.httpSrv.Close()
		_ = fix.ctrl.Close()
		fix.userC.Close()
		fix.nodeC.Close()
	})
	return fix
}

func assertNoTicketInBytes(t *testing.T, label string, raw []byte) {
	t.Helper()
	s := string(raw)
	for _, forbidden := range []string{"session_url", "tok=", "sig=", "exp=", "http://", "https://", "/v1/snapshot-objects/"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("%s leaked bearer ticket/URL substring %q: %s", label, forbidden, s)
		}
	}
}

func TestAgentSnapshotSettlement503RetryAfterRestartAndLostResponseIdempotency(t *testing.T) {
	// P1-1 & P2-1:
	// (0) Legacy pending settlement file containing "session_url" is migrated on startup,
	//     stripping URLs cleanly; EVERY temp & final file write is inspected and guaranteed
	//     to contain ZERO session URLs / bearer tickets!
	// (a) Attempt B genuinely fails with "DiskFull", action="fail" hits pre-write 503 ->
	//     ticketless pending record persists, journal has NO terminal failure -> control
	//     plane restarts (empty sessions) + Agent restarts (reloads real journal from disk) ->
	//     startup check sees active:true (keeps record), fresh poll supplies in-memory ticket ->
	//     retries fail(attB, DiskFull) without opening Attempt C, settles ONCE (1 audit)!
	// (b) action="fail" AND action="commit" succeed in DB on control plane, then response is
	//     dropped (502) -> control plane restarts (empty sessions) + Agent restarts ->
	//     node-mTLS GET /v1/snapshot-objects/settlements/{opID}?attempt_id=... clears settled
	//     records automatically WITHOUT command re-dispatch, audit count == 1, parent deletable!
	// (c) Normal sync (reportM2) ALSO clears a lost-response settled commit WITHOUT Agent restart!
	ctx := context.Background()
	tmp := t.TempDir()

	// Inspect EVERY temporary settlement file write to assert zero bearer tickets!
	var tempWrites atomic.Int32
	prevHook := onPendingSettlementWrite
	onPendingSettlementWrite = func(tmpPath string, raw []byte) {
		tempWrites.Add(1)
		assertNoTicketInBytes(t, "temp file "+tmpPath, raw)
	}
	defer func() { onPendingSettlementWrite = prevHook }()

	f := newE2EFixture(t, tmp)
	var targetMu sync.RWMutex
	curTarget := f.httpSrv.URL
	getTarget := func() string {
		targetMu.RLock()
		defer targetMu.RUnlock()
		return curTarget
	}
	restartCtrl := func() {
		f.restartControl()
		targetMu.Lock()
		curTarget = f.httpSrv.URL
		targetMu.Unlock()
	}

	// injectAction: "" | "fail" | "commit"; injectMode: 0=normal, 1=pre-write 503, 2=post-write 502
	var injectMu sync.Mutex
	var injectAction string
	var injectMode int
	var intercepted atomic.Int32
	var proxyURL string
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var matched bool
		var mode int
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") {
			injectMu.Lock()
			if injectAction != "" && injectMode != 0 && strings.Contains(string(body), `"action":"`+injectAction+`"`) {
				matched = true
				mode = injectMode
				injectMode = 0
				injectAction = ""
			}
			injectMu.Unlock()
		}
		if matched && mode == 1 {
			intercepted.Add(1)
			http.Error(w, "temporary outage before write", http.StatusServiceUnavailable)
			return
		}
		fwd, err := http.NewRequestWithContext(r.Context(), r.Method, getTarget()+r.URL.RequestURI(), bytes.NewReader(body))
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
		if matched && mode == 2 {
			intercepted.Add(1)
			http.Error(w, "connection reset after commit", http.StatusBadGateway)
			return
		}
		if resp.StatusCode == http.StatusOK && (r.URL.Path == "/v1/nodes/self/commands" || strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/session/")) {
			respBytes = []byte(strings.ReplaceAll(string(respBytes), getTarget(), proxyURL))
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
	proxyURL = proxy.URL

	proxyCA := filepath.Join(tmp, "proxy-ca.pem")
	_ = os.WriteFile(proxyCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0600)

	// Create parent snapshot first so we can verify exportPin release!
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p11-parent", protocol.SnapshotCreateRequest{Name: "p11-parent"})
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

	// Helper to build a fresh restarted Agent loading REAL main journal from jDir!
	newRestartedAgent := func(jDir string, rt protocol.Runtime) *agent {
		t.Helper()
		_ = os.MkdirAll(jDir, 0700)
		j, err := loadJournal(jDir)
		if err != nil {
			t.Fatalf("loadJournal(%s): %v", jDir, err)
		}
		nc, err := client.New(client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}
		a := &agent{
			cfg: Config{
				StateDir:        jDir,
				RuntimeStateDir: filepath.Join(jDir, "rt"),
				HelperPath:      "/bin/helper",
				CommandTimeout:  30 * time.Second,
				Client:          client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID},
			},
			control:      nc,
			recipes:      map[string]protocol.Environment{armRecipe.ID: armRecipe},
			runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
			guest:        func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
			capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
			public:       f.agent.public,
			journal:      j,
			journalDir:   jDir,
			local:        map[string]observed{},
			pending:      map[string]protocol.OperationResult{},
			observations: map[string]protocol.Observation{},
			forwards:     map[string]*storage.ForwardSet{},
			forwardBoot:  map[string]string{},
			prepared:     map[string]string{},
			runContext:   ctx,
		}
		for _, o := range j.Operations {
			if o.Result != nil {
				a.pending[o.Result.OperationID] = *o.Result
			}
		}
		if err := a.configureM2(ctx); err != nil {
			t.Fatalf("configureM2: %v", err)
		}
		return a
	}

	// (a) Attempt B genuinely fails with DiskFull + pre-write 503 on action="fail"!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p11-child-a", protocol.SnapshotCreateRequest{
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

	// Open Attempt A manually so Agent runs as Attempt B (AttemptCount == 2).
	stP, rawP := f.reqNode("GET", "/v1/nodes/self/commands", nil)
	if stP != 200 {
		t.Fatalf("poll commands: %d %s", stP, string(rawP))
	}
	var desA protocol.Desired
	_ = json.Unmarshal(rawP, &desA)
	var sessURLA string
	for _, cmd := range desA.Commands {
		if cmd.Operation.ID == c1.Operation.ID && cmd.SnapshotTicket != nil {
			for _, ch := range cmd.SnapshotTicket.Chunks {
				if ch.ChunkKey == snapshotSessionChunkKey {
					sessURLA = ch.URL
				}
			}
		}
	}
	reqOA, _ := http.NewRequest(http.MethodPut, sessURLA, strings.NewReader(`{"action":"open"}`))
	reqOA.Header.Set("Content-Type", "application/json")
	respOA, err := f.nodeHTTP.Do(reqOA)
	if err != nil || respOA.StatusCode != 200 {
		t.Fatalf("manual open A failed: err=%v resp=%v", err, respOA)
	}
	_ = respOA.Body.Close()

	jDir1 := filepath.Join(tmp, "agent-jdir-1")
	rtFail := &failingExportRuntime{workspaceMockRuntime: f.rt, exportErr: errors.New("DiskFull")}
	ag1 := newRestartedAgent(jDir1, rtFail)
	injectMu.Lock()
	injectAction, injectMode = "fail", 1
	injectMu.Unlock()
	intercepted.Store(0)
	if err := ag1.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag1.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if intercepted.Load() != 1 {
		t.Fatalf("expected 503 interception on fail action, got %d", intercepted.Load())
	}
	// Verify ticketless pending file on disk contains ZERO URL/token and journal did NOT freeze failure!
	diskRaw, err := os.ReadFile(filepath.Join(jDir1, pendingSettlementFile))
	if err != nil {
		t.Fatalf("expected pending settlement file after 503: %v", err)
	}
	assertNoTicketInBytes(t, "disk pending file after 503", diskRaw)
	if saved, ok := ag1.journal.Operations[c1.Operation.ID]; ok && saved.Result != nil {
		t.Fatalf("journal wrongly froze terminal result on 503: %+v", saved.Result)
	}

	// Also inject a legacy "session_url" field to prove startup migration strips it cleanly!
	var legacyMap map[string]map[string]any
	_ = json.Unmarshal(diskRaw, &legacyMap)
	legacyMap[c1.Operation.ID]["session_url"] = "https://control.example/v1/snapshot-objects/session/snap_legacy?tok=secret&sig=deadbeef"
	legacyBytes, _ := json.Marshal(legacyMap)
	_ = os.WriteFile(filepath.Join(jDir1, pendingSettlementFile), legacyBytes, 0600)

	// Restart CONTROL PLANE (empty sessions!) AND restart Agent (reloads journal + migrates legacy file)!
	restartCtrl()
	ag2 := newRestartedAgent(jDir1, rtFail)
	migratedRaw, err := os.ReadFile(filepath.Join(jDir1, pendingSettlementFile))
	if err != nil {
		t.Fatalf("expected active pending settlement kept across restart: %v", err)
	}
	assertNoTicketInBytes(t, "migrated pending file after restart", migratedRaw)

	// Full sync -> reconcile -> sync with fresh in-memory ticket settles Attempt B (NO Attempt C opened!).
	if err := ag2.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag2.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag2.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDir1, c1.Operation.ID); err != nil || ok {
		t.Fatalf("pending settlement not cleaned after retry: ok=%v err=%v", ok, err)
	}
	if gotAtt := f.attemptCount(t, c1.Operation.ID); gotAtt != 2 {
		t.Fatalf("expected AttemptCount==2 (no Attempt C opened), got %d", gotAtt)
	}
	if gotAud := f.auditCount(c1.Operation.ID, "operation.failed"); gotAud != 1 {
		t.Fatalf("expected exactly 1 operation.failed audit, got %d", gotAud)
	}
	st, raw = f.reqUser("GET", "/v1/operations/"+c1.Operation.ID, "", nil)
	var opDone protocol.Operation
	_ = json.Unmarshal(raw, &opDone)
	if opDone.State != "failed" || opDone.Error != "DiskFull" {
		t.Fatalf("expected failed/DiskFull, got %+v", opDone)
	}

	// (b-1) Lost-response 502 AFTER control-plane DB commit on action="fail" ->
	// control plane restarts (empty sessions!) + Agent restarts -> cleared WITHOUT re-dispatch, 1 audit!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p11-lost-fail", protocol.SnapshotCreateRequest{
		Name:             "lost-resp-fail",
		ParentSnapshotID: pCreate.SnapshotID,
	})
	if st != http.StatusAccepted {
		t.Fatalf("create lost-fail snap: %d %s", st, string(raw))
	}
	var cFail struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cFail)
	jDirFail := filepath.Join(tmp, "agent-jdir-lost-fail")
	agFail := newRestartedAgent(jDirFail, rtFail)
	injectMu.Lock()
	injectAction, injectMode = "fail", 2
	injectMu.Unlock()
	intercepted.Store(0)
	if err := agFail.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agFail.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if intercepted.Load() != 1 {
		t.Fatalf("expected lost-response 502 on fail, got %d", intercepted.Load())
	}
	failDisk, err := os.ReadFile(filepath.Join(jDirFail, pendingSettlementFile))
	if err != nil {
		t.Fatalf("expected ticketless pending file after lost fail response: %v", err)
	}
	assertNoTicketInBytes(t, "disk pending file after lost fail response", failDisk)
	// Restart BOTH control plane (wiping sessions) and Agent!
	// configureM2 performs ZERO remote GETs; the first normal sync clears the settled record without re-dispatch!
	restartCtrl()
	agFail2 := newRestartedAgent(jDirFail, rtFail)
	if err := agFail2.sync(ctx); err != nil {
		t.Fatalf("first sync after restart (fail): %v", err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirFail, cFail.Operation.ID); err != nil || ok {
		t.Fatalf("expected settled fail cleared across control+agent restart without re-dispatch: ok=%v err=%v", ok, err)
	}
	if gotAud := f.auditCount(cFail.Operation.ID, "operation.failed"); gotAud != 1 {
		t.Fatalf("expected exactly 1 audit for lost-response fail, got %d", gotAud)
	}

	// (b-2) Lost-response 502 AFTER control-plane DB commit on action="commit" ->
	// control plane restarts (empty sessions!) + Agent restarts -> cleared WITHOUT re-dispatch, 1 audit!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p11-lost-commit", protocol.SnapshotCreateRequest{
		Name:             "lost-resp-commit",
		ParentSnapshotID: pCreate.SnapshotID,
	})
	if st != http.StatusAccepted {
		t.Fatalf("create lost-commit snap: %d %s", st, string(raw))
	}
	var cCommit struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cCommit)
	jDirCommit := filepath.Join(tmp, "agent-jdir-lost-commit")
	agCommit := newRestartedAgent(jDirCommit, f.rt)
	injectMu.Lock()
	injectAction, injectMode = "commit", 2
	injectMu.Unlock()
	intercepted.Store(0)
	if err := agCommit.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agCommit.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if intercepted.Load() != 1 {
		t.Fatalf("expected lost-response 502 on commit, got %d", intercepted.Load())
	}
	commitDisk, err := os.ReadFile(filepath.Join(jDirCommit, pendingSettlementFile))
	if err != nil {
		t.Fatalf("expected ticketless pending file after lost commit response: %v", err)
	}
	assertNoTicketInBytes(t, "disk pending file after lost commit response", commitDisk)
	restartCtrl()
	agCommit2 := newRestartedAgent(jDirCommit, f.rt)
	if err := agCommit2.sync(ctx); err != nil {
		t.Fatalf("first sync after restart (commit): %v", err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirCommit, cCommit.Operation.ID); err != nil || ok {
		t.Fatalf("expected settled commit cleared across control+agent restart without re-dispatch: ok=%v err=%v", ok, err)
	}
	if gotAud := f.auditCount(cCommit.Operation.ID, "operation.succeeded"); gotAud != 1 {
		t.Fatalf("expected exactly 1 audit for lost-response commit, got %d", gotAud)
	}
	st, raw = f.reqUser("GET", "/v1/snapshots/"+cCommit.SnapshotID, "", nil)
	var snapC protocol.Snapshot
	_ = json.Unmarshal(raw, &snapC)
	if snapC.State != protocol.SnapshotStateReady {
		t.Fatalf("expected lost-response commit snapshot ready, got %+v", snapC)
	}

	// (c) Normal sync (reportM2) clears a lost-response settled commit WITHOUT restarting Agent!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p11-sync-clean", protocol.SnapshotCreateRequest{
		Name:             "sync-clean-commit",
		ParentSnapshotID: pCreate.SnapshotID,
	})
	if st != http.StatusAccepted {
		t.Fatalf("create sync-clean snap: %d %s", st, string(raw))
	}
	var cSync struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cSync)
	jDirSync := filepath.Join(tmp, "agent-jdir-sync")
	agSync := newRestartedAgent(jDirSync, f.rt)
	injectMu.Lock()
	injectAction, injectMode = "commit", 2
	injectMu.Unlock()
	if err := agSync.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agSync.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirSync, cSync.Operation.ID); err != nil || !ok {
		t.Fatalf("expected pending settlement retained before normal sync: ok=%v err=%v", ok, err)
	}
	// Normal sync calls reportM2 -> reconcilePendingSettlementsOnSync -> clears without restart!
	if err := agSync.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirSync, cSync.Operation.ID); err != nil || ok {
		t.Fatalf("expected normal sync to clear already-settled commit: ok=%v err=%v", ok, err)
	}
	if gotAud := f.auditCount(cSync.Operation.ID, "operation.succeeded"); gotAud != 1 {
		t.Fatalf("expected 1 audit for sync-clean commit, got %d", gotAud)
	}
	if tempWrites.Load() == 0 {
		t.Fatal("expected temp file write hook to observe writes")
	}

	// Verify ALL parent export pins released -> DELETE parent succeeds (200)!
	st, raw = f.reqUser("DELETE", "/v1/snapshots/"+pCreate.SnapshotID, "", nil)
	if st != http.StatusOK {
		t.Fatalf("parent snapshot still pinned after all settlements cleared: %d %s", st, string(raw))
	}
}

func TestAgentUnconfirmedSettlement403Empty2xxInvalidJSONRetainsAndRetriesSameAttempt(t *testing.T) {
	// P1-2: Through the FULL command -> journal -> sync -> re-dispatch loop, test BOTH
	// normal "commit" AND "fail" (DiskFull) encountering unconfirmed first responses:
	//   - HTTP 403 Forbidden (expired session / control-plane restart),
	//   - Empty 200 OK body,
	//   - Invalid JSON 200 OK body,
	//   - 200 OK with {"settled":false,"state":"succeeded"},
	//   - 200 OK with unknown state {"settled":true,"state":"mystery"}.
	// Assert in EVERY case:
	//   1. Pending record stays on disk (ticketless) and main journal has NO terminal result;
	//   2. Next sync refreshes ticket and reconcile retries the SAME attempt (AttemptCount==1,
	//      action="open" called once);
	//   3. commit publishes ready, fail preserves real "DiskFull", audit==1, parent deletable!
	ctx := context.Background()
	tmp := t.TempDir()
	f := newE2EFixture(t, tmp)

	// Create parent snapshot to verify exportPin release across every sub-case.
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p12-parent", protocol.SnapshotCreateRequest{Name: "p12-parent"})
	if st != http.StatusAccepted {
		t.Fatalf("create parent: %d %s", st, string(raw))
	}
	var pCreate struct {
		SnapshotID string `json:"snapshot_id"`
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

	type faultSpec struct {
		name       string
		statusCode int
		body       string
	}
	faults := []faultSpec{
		{name: "403_expired_session", statusCode: http.StatusForbidden, body: "forbidden"},
		{name: "empty_200", statusCode: http.StatusOK, body: ""},
		{name: "invalid_json_200", statusCode: http.StatusOK, body: "{broken-json"},
		{name: "settled_false_200", statusCode: http.StatusOK, body: `{"settled":false,"state":"succeeded"}`},
		{name: "unknown_state_200", statusCode: http.StatusOK, body: `{"settled":true,"state":"mystery"}`},
	}

	var faultMu sync.Mutex
	var targetAction string
	var activeFault *faultSpec
	var openCalls atomic.Int32
	var faultHits atomic.Int32
	var proxyURL string

	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") {
			if strings.Contains(string(body), `"action":"open"`) {
				openCalls.Add(1)
			}
			faultMu.Lock()
			if activeFault != nil && targetAction != "" && strings.Contains(string(body), `"action":"`+targetAction+`"`) {
				fs := *activeFault
				activeFault = nil
				targetAction = ""
				faultMu.Unlock()
				faultHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(fs.statusCode)
				_, _ = w.Write([]byte(fs.body))
				return
			}
			faultMu.Unlock()
		}
		fwd, err := http.NewRequestWithContext(r.Context(), r.Method, f.httpSrv.URL+r.URL.RequestURI(), bytes.NewReader(body))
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
		if resp.StatusCode == http.StatusOK && (r.URL.Path == "/v1/nodes/self/commands" || strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/session/")) {
			respBytes = []byte(strings.ReplaceAll(string(respBytes), f.httpSrv.URL, proxyURL))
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
	proxyURL = proxy.URL

	proxyCA := filepath.Join(tmp, "p12-proxy-ca.pem")
	_ = os.WriteFile(proxyCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0600)

	armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}
	newLoopAgent := func(jDir string, rt protocol.Runtime) *agent {
		t.Helper()
		_ = os.MkdirAll(jDir, 0700)
		j, err := loadJournal(jDir)
		if err != nil {
			t.Fatal(err)
		}
		nc, err := client.New(client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		a := &agent{
			cfg: Config{
				StateDir:        jDir,
				RuntimeStateDir: filepath.Join(jDir, "rt"),
				HelperPath:      "/bin/helper",
				CommandTimeout:  30 * time.Second,
				Client:          client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID},
			},
			control:      nc,
			recipes:      map[string]protocol.Environment{armRecipe.ID: armRecipe},
			runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
			guest:        func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
			capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
			public:       f.agent.public,
			journal:      j,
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

	rtFail := &failingExportRuntime{workspaceMockRuntime: f.rt, exportErr: errors.New("DiskFull")}
	for _, action := range []string{"commit", "fail"} {
		for _, flt := range faults {
			caseName := action + "_" + flt.name
			t.Run(caseName, func(t *testing.T) {
				st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p12-"+caseName, protocol.SnapshotCreateRequest{
					Name:             "p12-" + caseName,
					ParentSnapshotID: pCreate.SnapshotID,
				})
				if st != http.StatusAccepted {
					t.Fatalf("create snap: %d %s", st, string(raw))
				}
				var created struct {
					Operation  protocol.Operation `json:"operation"`
					SnapshotID string             `json:"snapshot_id"`
				}
				_ = json.Unmarshal(raw, &created)

				var rt protocol.Runtime = f.rt
				if action == "fail" {
					rt = rtFail
				}
				jDir := filepath.Join(tmp, "jdir-"+caseName)
				ag := newLoopAgent(jDir, rt)

				openCalls.Store(0)
				faultHits.Store(0)
				faultMu.Lock()
				targetAction = action
				fc := flt
				activeFault = &fc
				faultMu.Unlock()

				// Round 1: sync -> reconcile hits injected unconfirmed response!
				if err := ag.sync(ctx); err != nil {
					t.Fatalf("round 1 sync: %v", err)
				}
				if err := ag.reconcile(ctx); err != nil {
					t.Fatalf("round 1 reconcile: %v", err)
				}
				if faultHits.Load() != 1 {
					t.Fatalf("expected 1 injected fault hit, got %d", faultHits.Load())
				}
				if openCalls.Load() != 1 {
					t.Fatalf("expected 1 open call in round 1, got %d", openCalls.Load())
				}
				// Pending record MUST remain on disk (ticketless) and main journal MUST NOT freeze terminal Result!
				diskRaw, err := os.ReadFile(filepath.Join(jDir, pendingSettlementFile))
				if err != nil {
					t.Fatalf("pending settlement wrongly deleted on %s: %v", caseName, err)
				}
				assertNoTicketInBytes(t, caseName, diskRaw)
				pendingRec, pOk, pErr := getPendingSnapshotSettlement(jDir, created.Operation.ID)
				if pErr != nil || !pOk || pendingRec.AttemptID == "" {
					t.Fatalf("expected valid pending settlement record on %s: ok=%v err=%v", caseName, pOk, pErr)
				}
				jDisk, err := loadJournal(jDir)
				if err != nil {
					t.Fatalf("reload journal: %v", err)
				}
				if saved, ok := jDisk.Operations[created.Operation.ID]; ok && saved.Result != nil && (saved.Result.State == "succeeded" || saved.Result.State == "failed") {
					t.Fatalf("journal wrongly froze terminal result on %s: %+v", caseName, saved.Result)
				}

				// Round 2: normal sync refreshes ticket (and settlement check sees active:true),
				// then reconcile retries SAME attempt without calling open again!
				if err := ag.sync(ctx); err != nil {
					t.Fatalf("round 2 sync: %v", err)
				}
				if err := ag.reconcile(ctx); err != nil {
					t.Fatalf("round 2 reconcile: %v", err)
				}
				if err := ag.sync(ctx); err != nil {
					t.Fatalf("round 2 post-sync: %v", err)
				}

				if openCalls.Load() != 1 {
					t.Fatalf("expected NO new open call on retry, got %d", openCalls.Load())
				}
				if gotSettledAtt := f.settledAttemptID(t, created.Operation.ID); gotSettledAtt != pendingRec.AttemptID {
					t.Fatalf("settled attempt mismatch: got %q want original %q", gotSettledAtt, pendingRec.AttemptID)
				}
				if action == "fail" {
					if gotAtt := f.attemptCount(t, created.Operation.ID); gotAtt != 1 {
						t.Fatalf("expected DB AttemptCount==1, got %d", gotAtt)
					}
				}
				if _, ok, err := getPendingSnapshotSettlement(jDir, created.Operation.ID); err != nil || ok {
					t.Fatalf("pending settlement not cleared after confirmed retry: ok=%v err=%v", ok, err)
				}

				st, raw = f.reqUser("GET", "/v1/snapshots/"+created.SnapshotID, "", nil)
				var finalSnap protocol.Snapshot
				_ = json.Unmarshal(raw, &finalSnap)
				stOp, rawOp := f.reqUser("GET", "/v1/operations/"+created.Operation.ID, "", nil)
				if stOp != 200 {
					t.Fatalf("get op: %d %s", stOp, string(rawOp))
				}
				var finalOp protocol.Operation
				_ = json.Unmarshal(rawOp, &finalOp)

				if action == "commit" {
					if finalSnap.State != protocol.SnapshotStateReady || finalOp.State != "succeeded" {
						t.Fatalf("commit retry did not reach ready/succeeded: snap=%+v op=%+v", finalSnap, finalOp)
					}
					if aud := f.auditCountT(t, created.Operation.ID, "operation.succeeded"); aud != 1 {
						t.Fatalf("expected exactly 1 operation.succeeded audit, got %d", aud)
					}
				} else {
					if finalSnap.State != protocol.SnapshotStateFailed || finalSnap.Reason != "DiskFull" || finalOp.State != "failed" || finalOp.Error != "DiskFull" {
						t.Fatalf("fail retry lost real DiskFull reason: snap=%+v op=%+v", finalSnap, finalOp)
					}
					if aud := f.auditCountT(t, created.Operation.ID, "operation.failed"); aud != 1 {
						t.Fatalf("expected exactly 1 operation.failed audit, got %d", aud)
					}
				}
			})
		}
	}

	// All parent pins released -> DELETE parent succeeds!
	st, raw = f.reqUser("DELETE", "/v1/snapshots/"+pCreate.SnapshotID, "", nil)
	if st != http.StatusOK {
		t.Fatalf("parent snapshot still pinned after P1-2 matrix: %d %s", st, string(raw))
	}
}

func TestAgentPendingSettlementStrictPersistenceErrorsAndInFlightCancel(t *testing.T) {
	// P2-1: Verify strict error propagation & preservation of other operations on:
	// (1) Unreadable file (directory-in-place / chmod 0000);
	// (2) Corrupt JSON AND JSON "null" -> refuses overwrite, never opens new attempt;
	// (3) Rename failure AND syncDir failure -> returns persistence error (NOT retryable),
	//     preserves other operation records untouched;
	// (4) Context cancelled mid-flight during HTTP settlement PUT -> retains ticketless
	//     pending intent on disk and never freezes terminal failure;
	// (5) Delete failure after server confirmed settlement -> surfaces error & preserves
	//     other op -> after recovery + restart, startup flush clears settled op & keeps
	//     the other op intact with exactly 1 audit!
	ctx := context.Background()
	tmp := t.TempDir()

	// (1) Unreadable pending file (replace file with a directory so ReadFile fails even as root!).
	dirUnreadable := filepath.Join(tmp, "unreadable")
	_ = os.MkdirAll(filepath.Join(dirUnreadable, pendingSettlementFile), 0700)
	if _, _, err := getPendingSnapshotSettlement(dirUnreadable, "op-1"); err == nil {
		t.Fatal("expected error reading unreadable pending settlement path")
	}
	if err := putPendingSnapshotSettlement(dirUnreadable, pendingSnapshotSettlement{OperationID: "op-1", AttemptID: "att-1", Action: "fail", Reason: "err"}); err == nil {
		t.Fatal("expected put error on unreadable pending settlement path")
	}
	if err := (&agent{journalDir: dirUnreadable}).flushPendingSnapshotSettlements(ctx); err == nil {
		t.Fatal("expected startup flush error on unreadable pending settlement path")
	}

	// (2) Corrupt JSON & JSON null -> return error, preserve original file bytes untouched,
	//     AND executeSnapshot refuses to open a new attempt!
	var mockOpenCalls atomic.Int32
	mockSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"action":"open"`) {
			mockOpenCalls.Add(1)
		}
		http.Error(w, "unexpected call", http.StatusInternalServerError)
	}))
	defer mockSrv.Close()
	mockCA := filepath.Join(tmp, "mock-ca.pem")
	_ = os.WriteFile(mockCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mockSrv.Certificate().Raw}), 0600)

	rtEmpty := newWorkspaceMockRuntime(filepath.Join(tmp, "ws-p21"))
	_ = os.MkdirAll(filepath.Join(tmp, "ws-p21", "sbx-p21"), 0755)
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{name: "corrupt_json", payload: `{"op-other": broken`},
		{name: "json_null", payload: `null`},
	} {
		d := filepath.Join(tmp, tc.name)
		_ = os.MkdirAll(d, 0700)
		pFile := filepath.Join(d, pendingSettlementFile)
		_ = os.WriteFile(pFile, []byte(tc.payload), 0600)

		if err := putPendingSnapshotSettlement(d, pendingSnapshotSettlement{OperationID: "op-new", AttemptID: "att-new", Action: "fail", Reason: "x"}); err == nil {
			t.Fatalf("%s: expected put error without overwriting", tc.name)
		}
		afterRaw, _ := os.ReadFile(pFile)
		if string(afterRaw) != tc.payload {
			t.Fatalf("%s: file was overwritten! got %q want %q", tc.name, string(afterRaw), tc.payload)
		}
		ag := &agent{
			cfg:        Config{StateDir: d, Client: client.Config{URL: mockSrv.URL, CAFile: mockCA, Project: "poc", NodeID: "node-p21"}},
			journal:    journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
			journalDir: d,
			pending:    map[string]protocol.OperationResult{},
		}
		if err := ag.flushPendingSnapshotSettlements(ctx); err == nil {
			t.Fatalf("%s: expected startup flush error", tc.name)
		}
		mockOpenCalls.Store(0)
		cmd := protocol.Command{
			Operation: protocol.Operation{ID: "op-new", Action: "snapshot-create", SandboxID: "sbx-p21"},
			Sandbox:   protocol.Sandbox{ID: "sbx-p21", Project: "poc", Owner: "alice", Environment: protocol.Environment{Arch: "amd64"}},
			Snapshot:  &protocol.Snapshot{SnapshotID: "snap-p21", Project: "poc", Owner: "alice", SourceSandboxID: "sbx-p21", Arch: "amd64"},
			SnapshotTicket: &protocol.SnapshotTransferTicket{
				ManifestURL: &protocol.SnapshotPresignedURL{Method: http.MethodPut, URL: mockSrv.URL + "/v1/snapshot-objects/m", ExpiresAt: time.Now().Add(10 * time.Minute)},
				Chunks:      []protocol.SnapshotPresignedURL{{ChunkKey: snapshotSessionChunkKey, Method: http.MethodPut, URL: mockSrv.URL + "/v1/snapshot-objects/session", ExpiresAt: time.Now().Add(10 * time.Minute)}},
				ExpiresAt:   time.Now().Add(10 * time.Minute),
			},
		}
		err := ag.exportSnapshot(ctx, rtEmpty, cmd, protocol.RuntimeState{ID: "sbx-p21", State: "running", Ready: true})
		var pErr *snapshotSettlementPersistenceError
		if !errors.As(err, &pErr) {
			t.Fatalf("%s: expected snapshotSettlementPersistenceError, got %v", tc.name, err)
		}
		if mockOpenCalls.Load() != 0 {
			t.Fatalf("%s: executeSnapshot silently opened new attempt despite corrupt file!", tc.name)
		}
		if saved, ok := ag.journal.Operations["op-new"]; ok && saved.Result != nil {
			t.Fatalf("%s: journal should not freeze false terminal result on persistence error", tc.name)
		}
	}

	// (3) Rename failure AND syncDir failure -> returns persistence error (NOT retryable),
	//     and preserves other operation records untouched!
	dirFault := filepath.Join(tmp, "write-fault")
	otherRec := pendingSnapshotSettlement{OperationID: "op-keep-other", SnapshotID: "snap-keep", AttemptID: "att-keep", Action: "fail", Reason: "KeepMe"}
	if err := putPendingSnapshotSettlement(dirFault, otherRec); err != nil {
		t.Fatal(err)
	}
	txMock, err := newTransferTransport(client.Config{URL: mockSrv.URL, CAFile: mockCA})
	if err != nil {
		t.Fatal(err)
	}
	defer txMock.close()

	origRename := pendingSettlementRename
	pendingSettlementRename = func(oldpath, newpath string) error {
		return errors.New("injected rename EIO")
	}
	_, _, err = submitPendingSettlement(ctx, dirFault, txMock, mockSrv.URL+"/v1/snapshot-objects/session", pendingSnapshotSettlement{
		OperationID: "op-write-fail", AttemptID: "att-wf", Action: "fail", Reason: "Boom",
	})
	pendingSettlementRename = origRename
	var persistErr *snapshotSettlementPersistenceError
	if !errors.As(err, &persistErr) || errors.Is(err, errSnapshotSettlementRetryable) {
		t.Fatalf("rename failure must return persistence error (not retryable), got %v", err)
	}
	if got, ok, gerr := getPendingSnapshotSettlement(dirFault, "op-keep-other"); gerr != nil || !ok || got.Reason != "KeepMe" {
		t.Fatalf("rename failure damaged other op record: got=%+v ok=%v err=%v", got, ok, gerr)
	}

	origSyncDir := pendingSettlementSyncDir
	pendingSettlementSyncDir = func(dir string) error {
		return errors.New("injected dir fsync EIO")
	}
	err = putPendingSnapshotSettlement(dirFault, pendingSnapshotSettlement{
		OperationID: "op-sync-fail", AttemptID: "att-sf", Action: "fail", Reason: "SyncBoom",
	})
	pendingSettlementSyncDir = origSyncDir
	if err == nil || !strings.Contains(err.Error(), "injected dir fsync EIO") {
		t.Fatalf("expected propagated syncDir error, got %v", err)
	}

	// (4) Context cancelled mid-flight during HTTP settlement PUT -> retains ticketless
	//     pending intent on disk (never deletes it)!
	inFlightEntered := make(chan struct{})
	inFlightRelease := make(chan struct{})
	cancelSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inFlightEntered)
		<-inFlightRelease
	}))
	defer cancelSrv.Close()
	cancelCA := filepath.Join(tmp, "cancel-ca.pem")
	_ = os.WriteFile(cancelCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cancelSrv.Certificate().Raw}), 0600)
	txCancel, err := newTransferTransport(client.Config{URL: cancelSrv.URL, CAFile: cancelCA})
	if err != nil {
		t.Fatal(err)
	}
	defer txCancel.close()

	dirCancel := filepath.Join(tmp, "cancel-inflight")
	reqCtx, cancelReq := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		_, _, serr := submitPendingSettlement(reqCtx, dirCancel, txCancel, cancelSrv.URL+"/v1/snapshot-objects/session", pendingSnapshotSettlement{
			OperationID: "op-cancel-1", SnapshotID: "snap-cancel-1", AttemptID: "att-cancel-1", Action: "fail", Reason: "DiskFull",
		})
		doneCh <- serr
	}()
	<-inFlightEntered
	cancelReq()
	close(inFlightRelease)
	cancelErr := <-doneCh
	if !errors.Is(cancelErr, errSnapshotSettlementRetryable) {
		t.Fatalf("in-flight ctx cancel must return retryable error, got %v", cancelErr)
	}
	if kept, ok, kerr := getPendingSnapshotSettlement(dirCancel, "op-cancel-1"); kerr != nil || !ok || kept.Reason != "DiskFull" {
		t.Fatalf("in-flight ctx cancel dropped pending settlement: kept=%+v ok=%v err=%v", kept, ok, kerr)
	}

	// (5) Delete failure after server confirmed settlement + restart -> surfaces error,
	//     preserves other op, and after recovery + restart startup flush clears settled op
	//     while keeping the other active op intact, audit == 1!
	delE2EDir := filepath.Join(tmp, "del-e2e")
	_ = os.MkdirAll(delE2EDir, 0700)
	f := newE2EFixture(t, delE2EDir)
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r7-p21-del-1", protocol.SnapshotCreateRequest{Name: "p21-del-1"})
	if st != http.StatusAccepted {
		t.Fatalf("create snap1: %d %s", st, string(raw))
	}
	var cDel struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cDel)

	// Poll real ticket for cDel and open Attempt 1 manually so we can test delete failure on fail settlement.
	stP, rawP := f.reqNode("GET", "/v1/nodes/self/commands", nil)
	if stP != 200 {
		t.Fatalf("poll: %d %s", stP, string(rawP))
	}
	var desDel protocol.Desired
	_ = json.Unmarshal(rawP, &desDel)
	var sessURLDel string
	for _, cmd := range desDel.Commands {
		if cmd.Operation.ID == cDel.Operation.ID && cmd.SnapshotTicket != nil {
			for _, ch := range cmd.SnapshotTicket.Chunks {
				if ch.ChunkKey == snapshotSessionChunkKey {
					sessURLDel = ch.URL
				}
			}
		}
	}
	reqO, _ := http.NewRequest(http.MethodPut, sessURLDel, strings.NewReader(`{"action":"open"}`))
	reqO.Header.Set("Content-Type", "application/json")
	respO, err := f.nodeHTTP.Do(reqO)
	if err != nil || respO.StatusCode != 200 {
		t.Fatalf("open: err=%v resp=%v", err, respO)
	}
	var openInfo struct {
		AttemptID string `json:"attempt_id"`
	}
	_ = json.NewDecoder(respO.Body).Decode(&openInfo)
	_ = respO.Body.Close()

	dirDel := filepath.Join(tmp, "del-fail-dir")
	// Pre-populate a second unrelated operation in the same file to verify preservation!
	otherActive := pendingSnapshotSettlement{OperationID: "op-unrelated-9", SnapshotID: "snap-unrelated", AttemptID: "att-unrel", Action: "fail", Reason: "OtherErr"}
	if err := putPendingSnapshotSettlement(dirDel, otherActive); err != nil {
		t.Fatal(err)
	}
	txReal, err := newTransferTransport(f.agent.cfg.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer txReal.close()

	// Fail ONLY the second rename (the delete write after 200 {"settled":true})!
	var renameCount atomic.Int32
	pendingSettlementRename = func(oldpath, newpath string) error {
		if renameCount.Add(1) == 2 {
			return errors.New("injected delete rename EIO")
		}
		return os.Rename(oldpath, newpath)
	}
	_, _, delErr := submitPendingSettlement(ctx, dirDel, txReal, sessURLDel, pendingSnapshotSettlement{
		OperationID: cDel.Operation.ID, SnapshotID: cDel.SnapshotID, AttemptID: openInfo.AttemptID, Action: "fail", Reason: "DiskFull",
	})
	pendingSettlementRename = origRename

	var delPersistErr *snapshotSettlementPersistenceError
	if !errors.As(delErr, &delPersistErr) || delPersistErr.Op != "delete" {
		t.Fatalf("expected delete snapshotSettlementPersistenceError, got %v", delErr)
	}
	// Both records still intact on disk right after delete failure:
	if _, ok, err := getPendingSnapshotSettlement(dirDel, cDel.Operation.ID); err != nil || !ok {
		t.Fatalf("settled record should still be on disk after failed delete: ok=%v err=%v", ok, err)
	}
	if kept, ok, err := getPendingSnapshotSettlement(dirDel, otherActive.OperationID); err != nil || !ok || kept.Reason != "OtherErr" {
		t.Fatalf("other op record lost on delete failure: kept=%+v ok=%v err=%v", kept, ok, err)
	}

	// Simulate Agent restart after storage recovers: startup flush checks control plane,
	// clears cDel (settled:true) while returning error for unrelated nonexistent op AND keeping it!
	restartedAg := &agent{
		cfg:        f.agent.cfg,
		control:    f.nodeC,
		journalDir: dirDel,
	}
	flushErr := restartedAg.flushPendingSnapshotSettlements(ctx)
	if flushErr == nil {
		t.Fatal("expected joined flush error for unrelated nonexistent op")
	}
	if _, ok, err := getPendingSnapshotSettlement(dirDel, cDel.Operation.ID); err != nil || ok {
		t.Fatalf("expected settled cDel cleared on restart flush: ok=%v err=%v", ok, err)
	}
	if kept, ok, err := getPendingSnapshotSettlement(dirDel, otherActive.OperationID); err != nil || !ok || kept.Reason != "OtherErr" {
		t.Fatalf("unrelated op must be preserved when its status check fails: kept=%+v ok=%v err=%v", kept, ok, err)
	}
	if aud := f.auditCount(cDel.Operation.ID, "operation.failed"); aud != 1 {
		t.Fatalf("expected exactly 1 audit after delete-failure recovery, got %d", aud)
	}
}

func TestAgentR8StartupDecoupledFromRemote503AndHistorical404(t *testing.T) {
	// P1-1: Verify real configureM2 + subsequent sync/reconcile chain WITHOUT a second restart:
	// (a) First status GET returns 503 at startup -> configureM2 succeeds (nil), normal sync
	//     heartbeats & executes other commands, then after 503 recovers & backoff elapses
	//     the settled record is cleaned up automatically!
	// (b) 1 historical 404 + 1 valid active operation coexist at startup -> configureM2 succeeds,
	//     normal sync heartbeats & settles the valid op using its original attempt_id (0 new opens,
	//     1 audit), while historical 404 remains backed off and observable without killing the Agent!
	ctx := context.Background()
	tmp := t.TempDir()
	f := newE2EFixture(t, tmp)

	var fakeClockMu sync.Mutex
	fakeNow := time.Now()
	origNow := settlementReconcileNow
	settlementReconcileNow = func() time.Time {
		fakeClockMu.Lock()
		defer fakeClockMu.Unlock()
		return fakeNow
	}
	defer func() { settlementReconcileNow = origNow }()
	advanceClock := func(d time.Duration) {
		fakeClockMu.Lock()
		fakeNow = fakeNow.Add(d)
		fakeClockMu.Unlock()
	}

	var statusGetCalls atomic.Int32
	var status503Remaining atomic.Int32
	var commit502Once atomic.Int32
	var commitPre503Once atomic.Int32
	var openCalls atomic.Int32
	var proxyURL string
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/") {
			statusGetCalls.Add(1)
			if status503Remaining.Load() > 0 && status503Remaining.Add(-1) >= 0 {
				http.Error(w, "status endpoint temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") {
			if strings.Contains(string(body), `"action":"open"`) {
				openCalls.Add(1)
			}
			if strings.Contains(string(body), `"action":"commit"`) && commitPre503Once.CompareAndSwap(1, 0) {
				http.Error(w, "commit pre-write 503", http.StatusServiceUnavailable)
				return
			}
		}
		fwd, err := http.NewRequestWithContext(r.Context(), r.Method, f.httpSrv.URL+r.URL.RequestURI(), bytes.NewReader(body))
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
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") && strings.Contains(string(body), `"action":"commit"`) && commit502Once.CompareAndSwap(1, 0) {
			http.Error(w, "post-commit 502", http.StatusBadGateway)
			return
		}
		if resp.StatusCode == http.StatusOK && (r.URL.Path == "/v1/nodes/self/commands" || strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/session/")) {
			respBytes = []byte(strings.ReplaceAll(string(respBytes), f.httpSrv.URL, proxyURL))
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
	proxyURL = proxy.URL

	proxyCA := filepath.Join(tmp, "r8-p11-ca.pem")
	_ = os.WriteFile(proxyCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0600)
	armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}

	buildAgent := func(jDir string) *agent {
		t.Helper()
		_ = os.MkdirAll(jDir, 0700)
		j, err := loadJournal(jDir)
		if err != nil {
			t.Fatal(err)
		}
		nc, err := client.New(client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		return &agent{
			cfg: Config{
				StateDir:        jDir,
				RuntimeStateDir: filepath.Join(jDir, "rt"),
				HelperPath:      "/bin/helper",
				CommandTimeout:  30 * time.Second,
				Client:          client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID},
			},
			control:      nc,
			recipes:      map[string]protocol.Environment{armRecipe.ID: armRecipe},
			runtimes:     map[string]protocol.Runtime{"mac-vz": f.rt, "linux-firecracker": f.rt},
			guest:        func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
			capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
			public:       f.agent.public,
			journal:      j,
			journalDir:   jDir,
			local:        map[string]observed{},
			pending:      map[string]protocol.OperationResult{},
			observations: map[string]protocol.Observation{},
			forwards:     map[string]*storage.ForwardSet{},
			forwardBoot:  map[string]string{},
			prepared:     map[string]string{},
			runContext:   ctx,
		}
	}

	// (a) Lost-response 502 commit -> Agent restarts while status GET returns 503 ->
	// configureM2 MUST succeed (no exit!), normal sync keeps running, then after recovery clears record!
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r8-p11-a", protocol.SnapshotCreateRequest{Name: "r8-p11-a"})
	if st != http.StatusAccepted {
		t.Fatalf("create snap a: %d %s", st, string(raw))
	}
	var cA struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cA)
	jDirA := filepath.Join(tmp, "jdir-a")
	agA1 := buildAgent(jDirA)
	if err := agA1.configureM2(ctx); err != nil {
		t.Fatal(err)
	}
	commit502Once.Store(1)
	if err := agA1.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agA1.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirA, cA.Operation.ID); err != nil || !ok {
		t.Fatalf("expected pending record after 502: ok=%v err=%v", ok, err)
	}

	// Restart Agent while first status GET returns 503:
	// configureM2 MUST perform STRICTLY ZERO remote status GETs!
	statusGetCalls.Store(0)
	status503Remaining.Store(1)
	agA2 := buildAgent(jDirA)
	if err := agA2.configureM2(ctx); err != nil {
		t.Fatalf("configureM2 must NOT fail on remote 503 status GET, got: %v", err)
	}
	if statusGetCalls.Load() != 0 {
		t.Fatalf("configureM2 must make ZERO remote status GETs, got %d", statusGetCalls.Load())
	}
	// First normal sync hits 503 on status GET, records remote diagnostic without local error,
	// heartbeats cleanly, and executes another sandbox command without restarting!
	var box2Op protocol.Operation
	st, raw = f.reqUser("POST", "/v1/sandboxes", "r8-p11-other-box", protocol.Sandbox{
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled},
		Name:          "r8-other-box",
		NodeID:        f.nodeID,
		Runtime:       "mac-vz",
		Environment:   protocol.Environment{ID: armRecipe.ID, Arch: armRecipe.Arch, Image: armRecipe.Image, ImageSHA256: armRecipe.ImageSHA256},
		Resources:     protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	})
	if st != http.StatusAccepted {
		t.Fatalf("create other sandbox: %d %s", st, string(raw))
	}
	_ = json.Unmarshal(raw, &box2Op)
	if err := agA2.sync(ctx); err != nil {
		t.Fatalf("first sync with 503 status GET failed: %v", err)
	}
	if statusGetCalls.Load() != 1 {
		t.Fatalf("expected 1 status GET on first sync, got %d", statusGetCalls.Load())
	}
	if diag := agA2.settlementDiagnostics(); diag.LastRemoteErr == nil || diag.LastLocalErr != nil {
		t.Fatalf("expected remote diagnostic without local error after 503 sync, got %+v", diag)
	}
	if err := agA2.reconcile(ctx); err != nil {
		t.Fatalf("reconcile other sandbox failed: %v", err)
	}
	// Advance clock past 503 backoff so next sync clears settled record automatically!
	advanceClock(10 * time.Second)
	if err := agA2.sync(ctx); err != nil {
		t.Fatalf("post-recovery sync failed: %v", err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirA, cA.Operation.ID); err != nil || ok {
		t.Fatalf("expected settled record cleared after 503 recovery without restart: ok=%v err=%v", ok, err)
	}
	st, raw = f.reqUser("GET", "/v1/operations/"+box2Op.ID, "", nil)
	var opBox2 protocol.Operation
	_ = json.Unmarshal(raw, &opBox2)
	if opBox2.State != "succeeded" {
		t.Fatalf("other sandbox operation did not succeed: %+v", opBox2)
	}

	// (b) 1 historical 404 + 1 valid active commit coexist at startup ->
	// configureM2 succeeds, valid op settles with original attempt_id (0 new opens, 1 audit),
	// and historical 404 stays backed off without aborting Agent!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r8-p11-b", protocol.SnapshotCreateRequest{Name: "r8-p11-b"})
	if st != http.StatusAccepted {
		t.Fatalf("create snap b: %d %s", st, string(raw))
	}
	var cB struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cB)
	jDirB := filepath.Join(tmp, "jdir-b")
	agB1 := buildAgent(jDirB)
	if err := agB1.configureM2(ctx); err != nil {
		t.Fatal(err)
	}
	openCalls.Store(0)
	commitPre503Once.Store(1)
	if err := agB1.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agB1.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if openCalls.Load() != 1 {
		t.Fatalf("expected 1 open for valid op, got %d", openCalls.Load())
	}
	origRec, ok, err := getPendingSnapshotSettlement(jDirB, cB.Operation.ID)
	if err != nil || !ok {
		t.Fatalf("expected active pending record for cB: ok=%v err=%v", ok, err)
	}
	// Co-seed a historical non-existent op (returns 404 from control plane):
	histRec := pendingSnapshotSettlement{
		OperationID: "op-historical-404-0001",
		SnapshotID:  "snap-hist-404",
		AttemptID:   "att-hist-404",
		Action:      "fail",
		Reason:      "HistoricalErr",
	}
	if err := putPendingSnapshotSettlement(jDirB, histRec); err != nil {
		t.Fatal(err)
	}

	// Restart Agent with BOTH records on disk -> configureM2 MUST make ZERO GETs and succeed (nil)!
	statusGetCalls.Store(0)
	agB2 := buildAgent(jDirB)
	if err := agB2.configureM2(ctx); err != nil {
		t.Fatalf("configureM2 must NOT fail on historical 404, got: %v", err)
	}
	if statusGetCalls.Load() != 0 {
		t.Fatalf("configureM2 (case b) must make ZERO status GETs, got %d", statusGetCalls.Load())
	}
	if err := agB2.sync(ctx); err != nil {
		t.Fatalf("sync with historical 404 failed: %v", err)
	}
	if err := agB2.reconcile(ctx); err != nil {
		t.Fatalf("reconcile valid op alongside 404 failed: %v", err)
	}
	if err := agB2.sync(ctx); err != nil {
		t.Fatalf("post-settle sync failed: %v", err)
	}
	if openCalls.Load() != 1 {
		t.Fatalf("valid op must reuse original attempt without extra open, got %d", openCalls.Load())
	}
	if settledAtt := f.settledAttemptID(t, cB.Operation.ID); settledAtt != origRec.AttemptID {
		t.Fatalf("valid op settled wrong attempt: got %q want %q", settledAtt, origRec.AttemptID)
	}
	if aud := f.auditCountT(t, cB.Operation.ID, "operation.succeeded"); aud != 1 {
		t.Fatalf("expected 1 audit for cB, got %d", aud)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirB, cB.Operation.ID); err != nil || ok {
		t.Fatalf("expected valid op removed after settlement: ok=%v err=%v", ok, err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirB, histRec.OperationID); err != nil || !ok {
		t.Fatalf("expected historical 404 retained safely: ok=%v err=%v", ok, err)
	}
	if diag := agB2.settlementDiagnostics(); diag.RemoteErrCount == 0 || diag.LastLocalErr != nil {
		t.Fatalf("expected observable remote diagnostic for 404 without local error, got %+v", diag)
	}

	// (c) R9 P1-1: Valid terminal GET followed by unlink/rename/syncDir failure MUST NOT abort startup
	// (configureM2 makes 0 GETs!) and on first normal sync surfaces local diagnostic while heartbeats
	// and other commands continue, then clears cleanly once I/O recovers!
	st, raw = f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r9-p11-c", protocol.SnapshotCreateRequest{Name: "r9-p11-c"})
	if st != http.StatusAccepted {
		t.Fatalf("create snap c: %d %s", st, string(raw))
	}
	var cC struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &cC)
	jDirC := filepath.Join(tmp, "jdir-c")
	agC1 := buildAgent(jDirC)
	if err := agC1.configureM2(ctx); err != nil {
		t.Fatal(err)
	}
	commit502Once.Store(1)
	if err := agC1.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agC1.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	// Inject unlink EIO BEFORE restarting Agent -> configureM2 STILL succeeds (0 GETs!),
	// first normal sync sees valid terminal GET + unlink EIO -> heartbeat succeeds & local error visible!
	origRm := pendingSettlementRemove
	pendingSettlementRemove = func(string) error { return errors.New("startup-cleanup unlink EIO") }
	statusGetCalls.Store(0)
	agC2 := buildAgent(jDirC)
	if err := agC2.configureM2(ctx); err != nil {
		pendingSettlementRemove = origRm
		t.Fatalf("configureM2 must succeed even when future unlink would fail: %v", err)
	}
	if statusGetCalls.Load() != 0 {
		pendingSettlementRemove = origRm
		t.Fatalf("configureM2 (case c) must make ZERO status GETs, got %d", statusGetCalls.Load())
	}
	if err := agC2.sync(ctx); err != nil {
		pendingSettlementRemove = origRm
		t.Fatalf("first normal sync must still heartbeat when post-GET unlink fails: %v", err)
	}
	pendingSettlementRemove = origRm
	if diag := agC2.settlementDiagnostics(); diag.LastLocalErr == nil || !strings.Contains(diag.LastLocalErr.Error(), "startup-cleanup unlink EIO") {
		t.Fatalf("expected observable local unlink error on first sync, got %+v", diag)
	}
	// Once I/O recovers, next normal sync clears the settled record with audit == 1!
	if err := agC2.sync(ctx); err != nil {
		t.Fatalf("recovery sync failed: %v", err)
	}
	if _, ok, err := getPendingSnapshotSettlement(jDirC, cC.Operation.ID); err != nil || ok {
		t.Fatalf("expected cC cleared after unlink recovery: ok=%v err=%v", ok, err)
	}
	if aud := f.auditCountT(t, cC.Operation.ID, "operation.succeeded"); aud != 1 {
		t.Fatalf("expected 1 audit for cC, got %d", aud)
	}
}

func TestAgentR8ManagedNodeLeaseProtectedByBoundedRotatingReconcile(t *testing.T) {
	// P1-2 & R9 P2-1: Enable real managed-node Limits + execution lease enforcement (8s TTL).
	// Seed 4 pending settlement records across 4 distinct sandboxes while GET /settlements/
	// hangs for 9s (> 8s lease TTL!) with 350ms per-req / 600ms total budget. Assert:
	// 1. sync completes within bounded budget (<2s, well below 8s lease TTL),
	//    NEVER triggering 409 lease_required;
	// 2. Heartbeat renews lease and other sandbox inventory arrives cleanly;
	// 3. Tight lease (<6s) skips BEFORE acquiring pendingSettlementMu (zero lock wait, 0 GETs);
	// 4. Mid lease (6..8s) clamps total budget proportionally (<= leaseLeft/4);
	// 5. Contended pendingSettlementMu yields immediately so heartbeat is never blocked;
	// 6. Fair cursor rotation queries op-1,op-2 then op-3,op-4 across consecutive rounds even
	//    when all 4 ops stay active and due, then cleans up ALL 4 once settled!
	ctx := context.Background()
	tmp := t.TempDir()

	// Tighten test budgets slightly while keeping per-req & total budget realistic so test is fast & decisive.
	origMax := settlementReconcileMaxPerSync
	origPerReq := settlementReconcilePerReqTimeout
	origTotal := settlementReconcileTotalBudget
	origBase := settlementReconcileBaseBackoff
	origNow := settlementReconcileNow
	settlementReconcileMaxPerSync = 2
	settlementReconcilePerReqTimeout = 350 * time.Millisecond
	settlementReconcileTotalBudget = 600 * time.Millisecond
	settlementReconcileBaseBackoff = 2 * time.Second
	var fakeMu sync.Mutex
	fakeNow := time.Now()
	settlementReconcileNow = func() time.Time {
		fakeMu.Lock()
		defer fakeMu.Unlock()
		return fakeNow
	}
	defer func() {
		settlementReconcileMaxPerSync = origMax
		settlementReconcilePerReqTimeout = origPerReq
		settlementReconcileTotalBudget = origTotal
		settlementReconcileBaseBackoff = origBase
		settlementReconcileNow = origNow
	}()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const leaseTTL = 8 * time.Second
	var leaseMu sync.Mutex
	var leaseEpoch int64
	var leaseExpires time.Time
	var slowMode atomic.Bool
	slowMode.Store(true)
	var activeMode atomic.Bool
	var getCalls atomic.Int32
	var queriedMu sync.Mutex
	var queriedOps []string
	var reportCalls atomic.Int32
	var cmdReturned atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/lease":
			var req protocol.NodeLeaseRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			leaseMu.Lock()
			leaseEpoch++
			leaseExpires = time.Now().Add(leaseTTL)
			resp := protocol.NodeLease{InstanceID: req.InstanceID, Epoch: leaseEpoch, ExpiresAt: leaseExpires}
			leaseMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/reports":
			leaseMu.Lock()
			expired := leaseEpoch == 0 || !time.Now().Before(leaseExpires)
			if !expired {
				leaseExpires = time.Now().Add(leaseTTL)
			}
			leaseMu.Unlock()
			if expired {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "lease_required", Message: "lease expired"})
				return
			}
			reportCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes/self/commands":
			leaseMu.Lock()
			expired := leaseEpoch == 0 || !time.Now().Before(leaseExpires)
			ep := leaseEpoch
			leaseMu.Unlock()
			if expired {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "lease_required", Message: "lease expired"})
				return
			}
			des := protocol.Desired{
				LeaseEpoch:     ep,
				GrantPublicKey: base64.StdEncoding.EncodeToString(pub),
			}
			if cmdReturned.CompareAndSwap(false, true) {
				des.Sandboxes = []protocol.Sandbox{{ID: "sbx-other", NodeID: "node-managed-r8", Project: "poc"}}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(des)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/"):
			getCalls.Add(1)
			opID := strings.TrimPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/")
			attID := r.URL.Query().Get("attempt_id")
			queriedMu.Lock()
			queriedOps = append(queriedOps, opID)
			queriedMu.Unlock()
			if slowMode.Load() {
				select {
				case <-time.After(9 * time.Second):
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if activeMode.Load() {
				_ = json.NewEncoder(w).Encode(nodeSettlementStatusResponse{
					OperationID: opID,
					AttemptID:   attID,
					Active:      true,
					State:       "pending",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(nodeSettlementStatusResponse{
				OperationID: opID,
				AttemptID:   attID,
				Settled:     true,
				Terminal:    true,
				Active:      false,
				State:       "succeeded",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	nc, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-managed-r8"})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	jDir := filepath.Join(tmp, "managed-jdir")
	// Seed 4 pending settlements across 4 distinct sandboxes!
	for i := 1; i <= 4; i++ {
		if err := putPendingSnapshotSettlement(jDir, pendingSnapshotSettlement{
			OperationID: fmt.Sprintf("op-managed-%d", i),
			SnapshotID:  fmt.Sprintf("snap-managed-%d", i),
			AttemptID:   fmt.Sprintf("att-managed-%d", i),
			Action:      "fail",
			Reason:      "SlowTest",
		}); err != nil {
			t.Fatal(err)
		}
	}

	limits := protocol.NodeLimits{MaxVMs: 8, MaxVCPU: 8, MaxMemoryMiB: 8192, MaxDiskGiB: 64}
	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "ws-managed"))
	ag := &agent{
		cfg: Config{
			StateDir:        jDir,
			RuntimeStateDir: filepath.Join(jDir, "rt"),
			Limits:          &limits,
			Client:          client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-managed-r8"},
		},
		control:      nc,
		instanceID:   "inst-managed-r8",
		nextRenew:    time.Now().Add(time.Hour), // skip cert renew in test
		runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
		public:       pub,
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
	ag.installReportBudgetTransport()

	// Round 1 under slow GET (9s hang vs 8s leaseTTL): MUST hit bounded budget, execute <=2 GETs, and renew lease!
	start := time.Now()
	if err := ag.sync(ctx); err != nil {
		t.Fatalf("managed sync failed under slow status GETs (lease starved?): %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= 2*time.Second {
		t.Fatalf("sync took %v, expected bounded <2s well below 8s lease TTL", elapsed)
	}
	if reportCalls.Load() != 1 {
		t.Fatalf("expected heartbeat report to succeed, got %d", reportCalls.Load())
	}
	if gotG := getCalls.Load(); gotG == 0 || gotG > 2 {
		t.Fatalf("expected 1..2 status GETs in bounded round 1, got %d", gotG)
	}
	// Verify other sandbox inventory arrived cleanly and all 4 slow records remain intact:
	if des, ok := ag.snapshot(); !ok || len(des.Sandboxes) != 1 || des.Sandboxes[0].ID != "sbx-other" {
		t.Fatalf("other sandbox command/inventory blocked: ok=%v des=%+v", ok, des)
	}
	for i := 1; i <= 4; i++ {
		if _, ok, err := getPendingSnapshotSettlement(jDir, fmt.Sprintf("op-managed-%d", i)); err != nil || !ok {
			t.Fatalf("slow record op-managed-%d lost: ok=%v err=%v", i, ok, err)
		}
	}

	// R9 P2-1 extra assertions:
	// (A) Tight lease (<6s) skips immediately BEFORE acquiring pendingSettlementMu (0 GETs, no lock wait)!
	pendingSettlementMu.Lock()
	ag.mu.Lock()
	ag.lease.ExpiresAt = time.Now().Add(4 * time.Second)
	ag.mu.Unlock()
	getCalls.Store(0)
	lTight, rTight := ag.reconcilePendingSettlements(ctx)
	pendingSettlementMu.Unlock()
	if lTight != nil || rTight != nil || getCalls.Load() != 0 {
		t.Fatalf("tight lease (<6s) must skip immediately before lock/GETs: l=%v r=%v gets=%d", lTight, rTight, getCalls.Load())
	}

	// (B) Contended pendingSettlementMu under healthy lease yields immediately so heartbeat never blocks!
	ag.mu.Lock()
	ag.lease.ExpiresAt = time.Now().Add(20 * time.Second)
	ag.mu.Unlock()
	pendingSettlementMu.Lock()
	getCalls.Store(0)
	tLockStart := time.Now()
	if err := ag.sync(ctx); err != nil {
		pendingSettlementMu.Unlock()
		t.Fatalf("sync must not block or fail when pendingSettlementMu is contended: %v", err)
	}
	pendingSettlementMu.Unlock()
	if time.Since(tLockStart) >= 1*time.Second || getCalls.Load() != 0 {
		t.Fatalf("contended lock should yield immediately without GETs: dur=%v gets=%d", time.Since(tLockStart), getCalls.Load())
	}

	// (C) Proportional budget clamp for 6..8s lease headroom (7s -> <= 1.75s even when totalBudget=5s):
	settlementReconcileTotalBudget = 5 * time.Second
	settlementReconcilePerReqTimeout = 5 * time.Second
	fakeMu.Lock()
	fakeNow = fakeNow.Add(10 * time.Second)
	fakeMu.Unlock()
	ag.mu.Lock()
	ag.lease.ExpiresAt = time.Now().Add(6800 * time.Millisecond) // 6.8s / 4 = 1.7s cap!
	ag.mu.Unlock()
	tClampStart := time.Now()
	_, _ = ag.reconcilePendingSettlements(ctx)
	tClampDur := time.Since(tClampStart)
	if tClampDur > 2500*time.Millisecond {
		t.Fatalf("expected 6..8s lease headroom to clamp total budget well below 5s, took %v", tClampDur)
	}
	settlementReconcileTotalBudget = 600 * time.Millisecond
	settlementReconcilePerReqTimeout = 350 * time.Millisecond

	// (D) Fair cursor rotation: keep all 4 ops ACTIVE and due each round; verify cursor visits ALL 4
	// across two consecutive rounds without starving op-managed-3 / op-managed-4!
	slowMode.Store(false)
	activeMode.Store(true)
	ag.mu.Lock()
	ag.lease.ExpiresAt = time.Now().Add(25 * time.Second)
	ag.mu.Unlock()
	queriedMu.Lock()
	queriedOps = nil
	queriedMu.Unlock()
	for r := 0; r < 2; r++ {
		fakeMu.Lock()
		fakeNow = fakeNow.Add(10 * time.Second)
		fakeMu.Unlock()
		if _, rErr := ag.reconcilePendingSettlements(ctx); rErr != nil {
			t.Fatalf("active rotation round %d err: %v", r, rErr)
		}
	}
	queriedMu.Lock()
	seenSet := map[string]bool{}
	for _, id := range queriedOps {
		seenSet[id] = true
	}
	queriedMu.Unlock()
	if len(seenSet) != 4 {
		t.Fatalf("fair cursor rotation failed to visit all 4 active ops across 2 rounds: queried=%v", queriedOps)
	}

	// (E) Switch GET to settled:true and run bounded sync rounds -> ALL 4 cleared!
	activeMode.Store(false)
	fakeMu.Lock()
	fakeNow = fakeNow.Add(10 * time.Second)
	fakeMu.Unlock()
	for round := 0; round < 3; round++ {
		if err := ag.sync(ctx); err != nil {
			t.Fatalf("recovery sync round %d failed: %v", round, err)
		}
		fakeMu.Lock()
		fakeNow = fakeNow.Add(10 * time.Second)
		fakeMu.Unlock()
	}
	for i := 1; i <= 4; i++ {
		if _, ok, err := getPendingSnapshotSettlement(jDir, fmt.Sprintf("op-managed-%d", i)); err != nil || ok {
			t.Fatalf("op-managed-%d was not cleared after rotation recovery: ok=%v err=%v", i, ok, err)
		}
	}
}

func TestAgentR8NormalSyncSurfacesLocalPersistenceErrorsWithoutBreakingHeartbeat(t *testing.T) {
	// P2-1 & R9 P2-2: Inject real path-bearing os.PathError/os.LinkError read, delete, rename,
	// and syncDir failures during NORMAL a.sync(ctx). Assert:
	// 1. Local diagnostics, error callback, and stderr observe the full local error;
	// 2. Heartbeat NodeStatus.Reason carries ONLY the fixed public error category/stage
	//    (SnapshotSettlementPersistenceError/{read,delete,rename,sync}) while preserving any
	//    existing node reason;
	// 3. The full transmitted Report JSON NEVER leaks the unique local filesystem path marker!
	ctx := context.Background()
	tmp := t.TempDir()
	const secretPathMarker = "secret-local-state-marker-999"

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var lastReportedReason atomic.Value
	lastReportedReason.Store("")
	var lastReportJSON atomic.Value
	lastReportJSON.Store("")
	var reportsOK atomic.Int32
	var settleOpID atomic.Value
	settleOpID.Store("")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/lease":
			var req protocol.NodeLeaseRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.NodeLease{
				InstanceID: req.InstanceID, Epoch: 1, ExpiresAt: time.Now().Add(30 * time.Second),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/self/reports":
			rawBody, _ := io.ReadAll(r.Body)
			lastReportJSON.Store(string(rawBody))
			var rep protocol.Report
			_ = json.Unmarshal(rawBody, &rep)
			if rep.Status != nil {
				lastReportedReason.Store(rep.Status.Reason)
			}
			reportsOK.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes/self/commands":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.Desired{
				LeaseEpoch:     1,
				GrantPublicKey: base64.StdEncoding.EncodeToString(pub),
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/"):
			opID := strings.TrimPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/")
			attID := r.URL.Query().Get("attempt_id")
			if target, _ := settleOpID.Load().(string); target == "" || target == opID {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(nodeSettlementStatusResponse{
					OperationID: opID, AttemptID: attID, Settled: true, Terminal: true, Active: false, State: "succeeded",
				})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(nodeSettlementStatusResponse{
				OperationID: opID, AttemptID: attID, Active: true, State: "pending",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "ws-p21"))

	newSyncAgent := func(jDir string) (*agent, *atomic.Int32) {
		nc, err := client.New(client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-p21-sync"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		limits := protocol.NodeLimits{MaxVMs: 4, MaxVCPU: 4, MaxMemoryMiB: 4096, MaxDiskGiB: 32}
		ag := &agent{
			cfg:          Config{StateDir: jDir, RuntimeStateDir: filepath.Join(jDir, "rt"), Limits: &limits, Client: client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-p21-sync"}},
			control:      nc,
			instanceID:   "inst-p21-sync",
			nextRenew:    time.Now().Add(time.Hour),
			runtimes:     map[string]protocol.Runtime{"mac-vz": rt, "linux-firecracker": rt},
			public:       pub,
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
		var cbLocalHits atomic.Int32
		ag.setSettlementErrorHook(func(localErr, _ error) {
			if localErr != nil {
				cbLocalHits.Add(1)
			}
		})
		return ag, &cbLocalHits
	}

	assertPublicReasonNoPathLeak := func(t *testing.T, wantToken string) {
		t.Helper()
		gotR, _ := lastReportedReason.Load().(string)
		gotJSON, _ := lastReportJSON.Load().(string)
		if strings.Contains(gotR, secretPathMarker) || strings.Contains(gotJSON, secretPathMarker) {
			t.Fatalf("report leaked local filesystem path marker %q! reason=%q report=%s", secretPathMarker, gotR, gotJSON)
		}
		if !strings.Contains(gotR, wantToken) {
			t.Fatalf("expected NodeStatus.Reason to contain public token %q, got %q", wantToken, gotR)
		}
		if !strings.Contains(gotR, "node capacity inspection is unavailable") {
			t.Fatalf("expected pre-existing node reason preserved alongside %q, got %q", wantToken, gotR)
		}
	}

	// (1) Runtime read error with real path containing secretPathMarker:
	d1 := filepath.Join(tmp, secretPathMarker, "sync-read-err")
	_ = os.MkdirAll(filepath.Join(d1, pendingSettlementFile), 0700) // directory -> real os.PathError on ReadFile!
	ag1, hits1 := newSyncAgent(d1)
	if err := ag1.sync(ctx); err != nil {
		t.Fatalf("normal sync must still send heartbeat on local read error: %v", err)
	}
	if hits1.Load() != 1 || ag1.settlementDiagnostics().LastLocalErr == nil || !strings.Contains(ag1.settlementDiagnostics().LastLocalErr.Error(), secretPathMarker) {
		t.Fatalf("read error not surfaced locally: hits=%d diag=%+v", hits1.Load(), ag1.settlementDiagnostics())
	}
	assertPublicReasonNoPathLeak(t, "SnapshotSettlementPersistenceError/read")

	// (2) Delete (os.Remove) real os.PathError during normal sync:
	d2 := filepath.Join(tmp, "sync-remove-fail")
	_ = putPendingSnapshotSettlement(d2, pendingSnapshotSettlement{OperationID: "op-rm-1", AttemptID: "att-1", Action: "fail", Reason: "Err"})
	ag2, hits2 := newSyncAgent(d2)
	origRemove := pendingSettlementRemove
	pendingSettlementRemove = func(string) error {
		return &os.PathError{Op: "remove", Path: "/" + secretPathMarker + "/pending.json", Err: errors.New("EIO")}
	}
	err = ag2.sync(ctx)
	pendingSettlementRemove = origRemove
	if err != nil {
		t.Fatalf("normal sync failed on remove error: %v", err)
	}
	if hits2.Load() != 1 || ag2.settlementDiagnostics().LastLocalErr == nil || !strings.Contains(ag2.settlementDiagnostics().LastLocalErr.Error(), secretPathMarker) {
		t.Fatalf("remove failure not surfaced locally: hits=%d diag=%+v", hits2.Load(), ag2.settlementDiagnostics())
	}
	assertPublicReasonNoPathLeak(t, "SnapshotSettlementPersistenceError/delete")

	// (3) Rename real os.LinkError when deleting 1 of 2 records during normal sync (other op preserved!):
	d3 := filepath.Join(tmp, "sync-rename-fail")
	_ = putPendingSnapshotSettlement(d3, pendingSnapshotSettlement{OperationID: "op-rn-1", AttemptID: "att-1", Action: "fail", Reason: "Done"})
	_ = putPendingSnapshotSettlement(d3, pendingSnapshotSettlement{OperationID: "op-rn-2", AttemptID: "att-2", Action: "fail", Reason: "KeepActive"})
	settleOpID.Store("op-rn-1")
	ag3, hits3 := newSyncAgent(d3)
	origRename := pendingSettlementRename
	pendingSettlementRename = func(string, string) error {
		return &os.LinkError{Op: "rename", Old: "/" + secretPathMarker + "/a.tmp", New: "/" + secretPathMarker + "/pending.json", Err: errors.New("EIO")}
	}
	err = ag3.sync(ctx)
	pendingSettlementRename = origRename
	settleOpID.Store("")
	if err != nil {
		t.Fatalf("normal sync failed on rename error: %v", err)
	}
	if hits3.Load() != 1 || ag3.settlementDiagnostics().LastLocalErr == nil || !strings.Contains(ag3.settlementDiagnostics().LastLocalErr.Error(), secretPathMarker) {
		t.Fatalf("rename failure not surfaced locally: hits=%d diag=%+v", hits3.Load(), ag3.settlementDiagnostics())
	}
	assertPublicReasonNoPathLeak(t, "SnapshotSettlementPersistenceError/rename")
	if kept, ok, kerr := getPendingSnapshotSettlement(d3, "op-rn-2"); kerr != nil || !ok || kept.Reason != "KeepActive" {
		t.Fatalf("other op damaged by rename failure: kept=%+v ok=%v err=%v", kept, ok, kerr)
	}

	// (4) syncDir real os.PathError AFTER os.Remove succeeded -> MUST STILL be surfaced on that sync round!
	d4 := filepath.Join(tmp, "sync-syncdir-fail")
	_ = putPendingSnapshotSettlement(d4, pendingSnapshotSettlement{OperationID: "op-sd-1", AttemptID: "att-1", Action: "fail", Reason: "Err"})
	ag4, hits4 := newSyncAgent(d4)
	lastReportedReason.Store("")
	origSyncDir := pendingSettlementSyncDir
	pendingSettlementSyncDir = func(string) error {
		return &os.PathError{Op: "fsync", Path: "/" + secretPathMarker + "/journal", Err: errors.New("EIO")}
	}
	err = ag4.sync(ctx)
	pendingSettlementSyncDir = origSyncDir
	if err != nil {
		t.Fatalf("normal sync failed on syncDir error: %v", err)
	}
	if hits4.Load() != 1 || ag4.settlementDiagnostics().LastLocalErr == nil || !strings.Contains(ag4.settlementDiagnostics().LastLocalErr.Error(), secretPathMarker) {
		t.Fatalf("syncDir failure after unlink was missed! hits=%d diag=%+v", hits4.Load(), ag4.settlementDiagnostics())
	}
	assertPublicReasonNoPathLeak(t, "SnapshotSettlementPersistenceError/sync")
	if reportsOK.Load() != 4 {
		t.Fatalf("expected all 4 normal heartbeats to succeed, got %d", reportsOK.Load())
	}
}

func TestAgentR8StatusGETStrictMatrixRejectsInconsistentResponses(t *testing.T) {
	// P2-2: Feed every inconsistent GET /v1/snapshot-objects/settlements/{opID} response
	// combination into normal reconciliation. Assert the original pending settlement is
	// ALWAYS retained (never deleted), and subsequent retry settles the SAME attempt_id
	// with ZERO additional open calls!
	ctx := context.Background()
	tmp := t.TempDir()

	origNow := settlementReconcileNow
	var fakeMu sync.Mutex
	fakeNow := time.Now()
	settlementReconcileNow = func() time.Time {
		fakeMu.Lock()
		defer fakeMu.Unlock()
		return fakeNow
	}
	defer func() { settlementReconcileNow = origNow }()

	f := newE2EFixture(t, tmp)
	st, raw := f.reqUser("POST", "/v1/sandboxes/"+f.sandboxID+"/snapshots", "r8-p22-snap", protocol.SnapshotCreateRequest{Name: "r8-p22"})
	if st != http.StatusAccepted {
		t.Fatalf("create snap: %d %s", st, string(raw))
	}
	var created struct {
		Operation  protocol.Operation `json:"operation"`
		SnapshotID string             `json:"snapshot_id"`
	}
	_ = json.Unmarshal(raw, &created)

	badMatrix := []struct {
		name string
		resp nodeSettlementStatusResponse
	}{
		{name: "settled_empty_state", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Settled: true, Terminal: true, Active: false, State: ""}},
		{name: "settled_unknown_state", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Settled: true, Terminal: true, Active: false, State: "mystery"}},
		{name: "settled_not_terminal", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Settled: true, Terminal: false, Active: false, State: "succeeded"}},
		{name: "active_and_terminal", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Active: true, Terminal: true, State: "pending"}},
		{name: "superseded_not_terminal", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Superseded: true, Terminal: false, Active: false, State: "pending"}},
		{name: "superseded_and_active", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Superseded: true, Terminal: true, Active: true, State: "pending"}},
		{name: "terminal_pending_without_superseded", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Terminal: true, Active: false, State: "pending"}},
		{name: "terminal_empty_state", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID, Terminal: true, Active: false, State: ""}},
		{name: "all_false", resp: nodeSettlementStatusResponse{OperationID: created.Operation.ID}},
	}

	var curBadMu sync.Mutex
	var curBad *nodeSettlementStatusResponse
	var commitPre503Once atomic.Int32
	commitPre503Once.Store(1)
	var openCalls atomic.Int32
	var proxyURL string

	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/settlements/") {
			curBadMu.Lock()
			b := curBad
			curBadMu.Unlock()
			if b != nil {
				cp := *b
				cp.AttemptID = r.URL.Query().Get("attempt_id")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(cp)
				return
			}
		}
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/v1/snapshot-objects/") {
			if strings.Contains(string(body), `"action":"open"`) {
				openCalls.Add(1)
			}
			if strings.Contains(string(body), `"action":"commit"`) && commitPre503Once.CompareAndSwap(1, 0) {
				http.Error(w, "pre-write 503", http.StatusServiceUnavailable)
				return
			}
		}
		fwd, err := http.NewRequestWithContext(r.Context(), r.Method, f.httpSrv.URL+r.URL.RequestURI(), bytes.NewReader(body))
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
		if resp.StatusCode == http.StatusOK && (r.URL.Path == "/v1/nodes/self/commands" || strings.HasPrefix(r.URL.Path, "/v1/snapshot-objects/session/")) {
			respBytes = []byte(strings.ReplaceAll(string(respBytes), f.httpSrv.URL, proxyURL))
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
	proxyURL = proxy.URL

	proxyCA := filepath.Join(tmp, "p22-ca.pem")
	_ = os.WriteFile(proxyCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0600)
	nc, err := client.New(client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	jDir := filepath.Join(tmp, "p22-jdir")
	_ = os.MkdirAll(jDir, 0700)
	j, _ := loadJournal(jDir)
	armRecipe := protocol.Environment{ID: "env-arm", Arch: "arm64", Image: "/img/arm", ImageSHA256: strings.Repeat("a", 64), HelperPath: "/bin/helper"}
	ag := &agent{
		cfg:          Config{StateDir: jDir, RuntimeStateDir: filepath.Join(jDir, "rt"), HelperPath: "/bin/helper", CommandTimeout: 30 * time.Second, Client: client.Config{URL: proxy.URL, CAFile: proxyCA, Project: "poc", NodeID: f.nodeID}},
		control:      nc,
		recipes:      map[string]protocol.Environment{armRecipe.ID: armRecipe},
		runtimes:     map[string]protocol.Runtime{"mac-vz": f.rt, "linux-firecracker": f.rt},
		guest:        func(ep protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: ep.Address} },
		capabilities: []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}},
		public:       f.agent.public,
		journal:      j,
		journalDir:   jDir,
		local:        map[string]observed{},
		pending:      map[string]protocol.OperationResult{},
		observations: map[string]protocol.Observation{},
		forwards:     map[string]*storage.ForwardSet{},
		forwardBoot:  map[string]string{},
		prepared:     map[string]string{},
		runContext:   ctx,
	}
	if err := ag.configureM2(ctx); err != nil {
		t.Fatal(err)
	}
	// Run round 1 -> opens Attempt 1, hits pre-write 503 on commit -> persists ticketless commit intent!
	if err := ag.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	origRec, ok, err := getPendingSnapshotSettlement(jDir, created.Operation.ID)
	if err != nil || !ok {
		t.Fatalf("expected pending record after 503: ok=%v err=%v", ok, err)
	}

	// Run EVERY inconsistent GET response through reconcilePendingSettlements -> MUST retain record!
	for _, tc := range badMatrix {
		curBadMu.Lock()
		cp := tc.resp
		curBad = &cp
		curBadMu.Unlock()
		fakeMu.Lock()
		fakeNow = fakeNow.Add(10 * time.Minute)
		fakeMu.Unlock()
		lErr, rErr := ag.reconcilePendingSettlements(ctx)
		if lErr != nil || rErr == nil {
			t.Fatalf("%s: expected remote rejection without local error, got lErr=%v rErr=%v", tc.name, lErr, rErr)
		}
		kept, kOk, kErr := getPendingSnapshotSettlement(jDir, created.Operation.ID)
		if kErr != nil || !kOk || kept.AttemptID != origRec.AttemptID {
			t.Fatalf("%s: inconsistent GET wrongly deleted/altered original attempt! ok=%v err=%v kept=%+v", tc.name, kOk, kErr, kept)
		}
	}

	// Restore real GET endpoint -> sync + reconcile commits the EXACT original attempt (openCalls STILL 1)!
	curBadMu.Lock()
	curBad = nil
	curBadMu.Unlock()
	fakeMu.Lock()
	fakeNow = fakeNow.Add(10 * time.Minute)
	fakeMu.Unlock()
	if err := ag.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ag.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if openCalls.Load() != 1 {
		t.Fatalf("expected openCalls==1 (original attempt reused), got %d", openCalls.Load())
	}
	if gotAtt := f.settledAttemptID(t, created.Operation.ID); gotAtt != origRec.AttemptID {
		t.Fatalf("settled attempt mismatch: got %q want %q", gotAtt, origRec.AttemptID)
	}
	if aud := f.auditCountT(t, created.Operation.ID, "operation.succeeded"); aud != 1 {
		t.Fatalf("expected 1 audit, got %d", aud)
	}
}

func TestAgentR8LegacyTempFileCleanupOnStartup(t *testing.T) {
	// P2-3: Verify startup cleanup of legacy .snapshot-settlement-*.tmp files in managed journal dir:
	// (a) Only leftover .tmp file (containing legacy session_url) + unrelated keep.txt ->
	//     .tmp deleted & syncDir called, zero tickets remain anywhere in dir, keep.txt untouched!
	// (b) Both formal file (with legacy session_url) AND leftover .tmp coexist + keep.txt ->
	//     .tmp deleted, formal file migrated ticketless, zero tickets anywhere in dir, keep.txt untouched!
	// (c) Symlink matching .snapshot-settlement-*.tmp -> Lstat refuses with error without deleting target!
	ctx := context.Background()
	tmp := t.TempDir()

	assertDirHasZeroTickets := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), pendingSettlementTmpPrefix) && strings.HasSuffix(e.Name(), pendingSettlementTmpSuffix) {
				t.Fatalf("leftover temp file not removed: %s", e.Name())
			}
			if e.Type().IsRegular() {
				b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
				if rerr != nil {
					t.Fatalf("read %s: %v", e.Name(), rerr)
				}
				assertNoTicketInBytes(t, filepath.Join(dir, e.Name()), b)
			}
		}
	}

	var syncDirCalls atomic.Int32
	origSyncDir := pendingSettlementSyncDir
	pendingSettlementSyncDir = func(dir string) error {
		syncDirCalls.Add(1)
		return origSyncDir(dir)
	}
	defer func() { pendingSettlementSyncDir = origSyncDir }()

	// (a) Leftover legacy .tmp ONLY (no formal file):
	dirA := filepath.Join(tmp, "only-tmp")
	_ = os.MkdirAll(dirA, 0700)
	_ = os.WriteFile(filepath.Join(dirA, ".snapshot-settlement-legacy1.tmp"), []byte(`{"op-1":{"operation_id":"op-1","attempt_id":"att-1","action":"fail","session_url":"https://ctrl/v1/snapshot-objects/session/s1?tok=secret&sig=abc"}}`), 0600)
	_ = os.WriteFile(filepath.Join(dirA, "keep.txt"), []byte("unrelated-data"), 0600)
	syncDirCalls.Store(0)
	agA := &agent{journalDir: dirA, journal: journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}, pending: map[string]protocol.OperationResult{}}
	if err := agA.sanitizeAndBudgetPending(ctx); err != nil {
		t.Fatalf("case a sanitize failed: %v", err)
	}
	if syncDirCalls.Load() == 0 {
		t.Fatal("case a expected syncDir after removing legacy temp file")
	}
	assertDirHasZeroTickets(t, dirA)
	if _, ok, err := getPendingSnapshotSettlement(dirA, "op-1"); err != nil || ok {
		t.Fatalf("case a leftover temp must NOT be treated as durable intent: ok=%v err=%v", ok, err)
	}
	if keep, _ := os.ReadFile(filepath.Join(dirA, "keep.txt")); string(keep) != "unrelated-data" {
		t.Fatalf("case a unrelated file modified: %q", string(keep))
	}

	// (b) Both formal file (legacy session_url) AND leftover .tmp coexist:
	dirB := filepath.Join(tmp, "both-formal-and-tmp")
	_ = os.MkdirAll(dirB, 0700)
	_ = os.WriteFile(filepath.Join(dirB, ".snapshot-settlement-legacy2.tmp"), []byte(`{"op-half":{"session_url":"https://ctrl/v1/snapshot-objects/session/s2?tok=half"}}`), 0600)
	_ = os.WriteFile(filepath.Join(dirB, pendingSettlementFile), []byte(`{"op-real":{"operation_id":"op-real","attempt_id":"att-real","action":"fail","reason":"DiskFull","session_url":"https://ctrl/v1/snapshot-objects/session/s3?tok=formal&sig=xyz"}}`), 0600)
	_ = os.WriteFile(filepath.Join(dirB, "keep.txt"), []byte("keep-b"), 0600)
	agB := &agent{journalDir: dirB, journal: journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}, pending: map[string]protocol.OperationResult{}}
	if err := agB.sanitizeAndBudgetPending(ctx); err != nil {
		t.Fatalf("case b sanitize failed: %v", err)
	}
	assertDirHasZeroTickets(t, dirB)
	rec, ok, err := getPendingSnapshotSettlement(dirB, "op-real")
	if err != nil || !ok || rec.AttemptID != "att-real" || rec.Reason != "DiskFull" {
		t.Fatalf("case b formal record damaged after migration: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	if keep, _ := os.ReadFile(filepath.Join(dirB, "keep.txt")); string(keep) != "keep-b" {
		t.Fatalf("case b unrelated file modified: %q", string(keep))
	}

	// (c) Symlink matching .snapshot-settlement-*.tmp -> refused without following or deleting target!
	dirC := filepath.Join(tmp, "symlink-tmp")
	_ = os.MkdirAll(dirC, 0700)
	outsideTarget := filepath.Join(tmp, "outside-precious.txt")
	_ = os.WriteFile(outsideTarget, []byte("precious"), 0600)
	if err := os.Symlink(outsideTarget, filepath.Join(dirC, ".snapshot-settlement-evil.tmp")); err != nil {
		t.Fatal(err)
	}
	agC := &agent{journalDir: dirC, journal: journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}, pending: map[string]protocol.OperationResult{}}
	if err := agC.sanitizeAndBudgetPending(ctx); err == nil {
		t.Fatal("case c expected error refusing symlink temp path")
	}
	if got, err := os.ReadFile(outsideTarget); err != nil || string(got) != "precious" {
		t.Fatalf("case c symlink target was affected: err=%v got=%q", err, string(got))
	}

	// (d) R9 P2-3: Mixed directory with earlier-sorted regular temp file A + later-sorted symlink B ->
	// A is removed, B fails, syncDir STILL runs and errors.Join surfaces BOTH symlink error and syncDir error!
	dirD := filepath.Join(tmp, "mixed-reg-then-symlink")
	_ = os.MkdirAll(dirD, 0700)
	_ = os.WriteFile(filepath.Join(dirD, ".snapshot-settlement-a.tmp"), []byte("legacy-a"), 0600)
	if err := os.Symlink(outsideTarget, filepath.Join(dirD, ".snapshot-settlement-b.tmp")); err != nil {
		t.Fatal(err)
	}
	syncDirCalls.Store(0)
	pendingSettlementSyncDir = func(dir string) error {
		syncDirCalls.Add(1)
		return errors.New("injected mixed syncDir EIO")
	}
	agD := &agent{journalDir: dirD, journal: journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}, pending: map[string]protocol.OperationResult{}}
	mixedErr := agD.sanitizeAndBudgetPending(ctx)
	pendingSettlementSyncDir = origSyncDir
	if syncDirCalls.Load() != 1 {
		t.Fatalf("case d expected syncDir called once after deleting A before failing on B, got %d", syncDirCalls.Load())
	}
	if mixedErr == nil || !strings.Contains(mixedErr.Error(), "non-regular") || !strings.Contains(mixedErr.Error(), "injected mixed syncDir EIO") {
		t.Fatalf("case d expected BOTH non-regular error and syncDir error joined, got: %v", mixedErr)
	}
	if _, err := os.Stat(filepath.Join(dirD, ".snapshot-settlement-a.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("case d expected regular file A deleted, stat err=%v", err)
	}
	if got, err := os.ReadFile(outsideTarget); err != nil || string(got) != "precious" {
		t.Fatalf("case d symlink target was affected: err=%v got=%q", err, string(got))
	}

	// (e) R9 P2-3: Two regular temp files A and B where removing B fails -> syncDir STILL runs after A!
	dirE := filepath.Join(tmp, "second-remove-fails")
	_ = os.MkdirAll(dirE, 0700)
	_ = os.WriteFile(filepath.Join(dirE, ".snapshot-settlement-a.tmp"), []byte("a"), 0600)
	_ = os.WriteFile(filepath.Join(dirE, ".snapshot-settlement-b.tmp"), []byte("b"), 0600)
	origRm := pendingSettlementRemove
	var rmCount atomic.Int32
	pendingSettlementRemove = func(p string) error {
		if rmCount.Add(1) == 2 {
			return errors.New("injected second remove EIO")
		}
		return origRm(p)
	}
	syncDirCalls.Store(0)
	pendingSettlementSyncDir = func(dir string) error {
		syncDirCalls.Add(1)
		return errors.New("injected second syncDir EIO")
	}
	agE := &agent{journalDir: dirE, journal: journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}, pending: map[string]protocol.OperationResult{}}
	rmErr := agE.sanitizeAndBudgetPending(ctx)
	pendingSettlementRemove = origRm
	pendingSettlementSyncDir = origSyncDir
	if syncDirCalls.Load() != 1 {
		t.Fatalf("case e expected syncDir called once after deleting A, got %d", syncDirCalls.Load())
	}
	if rmErr == nil || !strings.Contains(rmErr.Error(), "injected second remove EIO") || !strings.Contains(rmErr.Error(), "injected second syncDir EIO") {
		t.Fatalf("case e expected BOTH remove error and syncDir error joined, got: %v", rmErr)
	}
}

func TestAgentR8CommitRecordValidationRejectsMissingOrCorruptSummary(t *testing.T) {
	// P2-4: Shared record validation across load / put / submit:
	// (a) Legacy R7 commit record omitting outer snapshot_id (valid Snapshot.SnapshotID) is accepted;
	// (b) Missing Snapshot summary, (c) SnapshotID mismatch (outer or command), and
	// (d) Invalid Snapshot summary (failing Validate()) all return snapshotSettlementPersistenceError,
	// leave original file bytes untouched, send ZERO PUTs, and open ZERO new attempts!
	ctx := context.Background()
	tmp := t.TempDir()

	validSummary := protocol.SnapshotOperationResult{
		SnapshotID:      "snap-valid-1",
		ManifestSHA256:  strings.Repeat("a", 64),
		PlainTreeSHA256: strings.Repeat("b", 64),
		LogicalBytes:    128,
		StoredBytes:     64,
	}

	// (a) Legacy R7 commit record (no outer snapshot_id, valid Snapshot.SnapshotID) -> accepted!
	dirLegacy := filepath.Join(tmp, "legacy-r7-commit")
	_ = os.MkdirAll(dirLegacy, 0700)
	legacyPayload := fmt.Sprintf(`{"op-r7":{"operation_id":"op-r7","attempt_id":"att-r7","action":"commit","snapshot":{"snapshot_id":"%s","manifest_sha256":"%s","plain_tree_sha256":"%s","logical_bytes":128,"stored_bytes":64}}}`,
		validSummary.SnapshotID, validSummary.ManifestSHA256, validSummary.PlainTreeSHA256)
	_ = os.WriteFile(filepath.Join(dirLegacy, pendingSettlementFile), []byte(legacyPayload), 0600)
	gotLegacy, ok, err := getPendingSnapshotSettlement(dirLegacy, "op-r7")
	if err != nil || !ok || gotLegacy.Snapshot == nil || gotLegacy.Snapshot.SnapshotID != validSummary.SnapshotID {
		t.Fatalf("legacy R7 commit record should be accepted: got=%+v ok=%v err=%v", gotLegacy, ok, err)
	}
	if err := validatePendingSettlementRecord("op-r7", gotLegacy, validSummary.SnapshotID); err != nil {
		t.Fatalf("legacy R7 commit validation against matching command failed: %v", err)
	}

	var putCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		putCalls.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()
	caFile := filepath.Join(tmp, "p24-ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	rt := newWorkspaceMockRuntime(filepath.Join(tmp, "ws-p24"))
	_ = os.MkdirAll(filepath.Join(tmp, "ws-p24", "sbx-p24"), 0755)

	negCases := []struct {
		name      string
		fileJSON  string
		cmdSnapID string
	}{
		{
			name:      "missing_summary",
			fileJSON:  `{"op-bad":{"operation_id":"op-bad","snapshot_id":"snap-valid-1","attempt_id":"att-1","action":"commit"}}`,
			cmdSnapID: "snap-valid-1",
		},
		{
			name: "outer_snapshot_id_mismatch",
			fileJSON: fmt.Sprintf(`{"op-bad":{"operation_id":"op-bad","snapshot_id":"snap-other","attempt_id":"att-1","action":"commit","snapshot":{"snapshot_id":"%s","manifest_sha256":"%s","plain_tree_sha256":"%s","logical_bytes":128,"stored_bytes":64}}}`,
				validSummary.SnapshotID, validSummary.ManifestSHA256, validSummary.PlainTreeSHA256),
			cmdSnapID: "snap-valid-1",
		},
		{
			name: "command_snapshot_id_mismatch",
			fileJSON: fmt.Sprintf(`{"op-bad":{"operation_id":"op-bad","snapshot_id":"%s","attempt_id":"att-1","action":"commit","snapshot":{"snapshot_id":"%s","manifest_sha256":"%s","plain_tree_sha256":"%s","logical_bytes":128,"stored_bytes":64}}}`,
				validSummary.SnapshotID, validSummary.SnapshotID, validSummary.ManifestSHA256, validSummary.PlainTreeSHA256),
			cmdSnapID: "snap-different-cmd",
		},
		{
			name:      "invalid_summary_bad_sha",
			fileJSON:  `{"op-bad":{"operation_id":"op-bad","snapshot_id":"snap-valid-1","attempt_id":"att-1","action":"commit","snapshot":{"snapshot_id":"snap-valid-1","manifest_sha256":"not-a-sha","plain_tree_sha256":"not-a-sha"}}}`,
			cmdSnapID: "snap-valid-1",
		},
		{
			name: "empty_object_key",
			fileJSON: fmt.Sprintf(`{"":{"operation_id":"op-bad","snapshot_id":"%s","attempt_id":"att-1","action":"commit","snapshot":{"snapshot_id":"%s","manifest_sha256":"%s","plain_tree_sha256":"%s","logical_bytes":128,"stored_bytes":64}}}`,
				validSummary.SnapshotID, validSummary.SnapshotID, validSummary.ManifestSHA256, validSummary.PlainTreeSHA256),
			cmdSnapID: "snap-valid-1",
		},
		{
			name: "mismatched_non_empty_key",
			fileJSON: fmt.Sprintf(`{"op-wrong-key":{"operation_id":"op-bad","snapshot_id":"%s","attempt_id":"att-1","action":"commit","snapshot":{"snapshot_id":"%s","manifest_sha256":"%s","plain_tree_sha256":"%s","logical_bytes":128,"stored_bytes":64}}}`,
				validSummary.SnapshotID, validSummary.SnapshotID, validSummary.ManifestSHA256, validSummary.PlainTreeSHA256),
			cmdSnapID: "snap-valid-1",
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			d := filepath.Join(tmp, "neg-"+tc.name)
			_ = os.MkdirAll(d, 0700)
			pFile := filepath.Join(d, pendingSettlementFile)
			_ = os.WriteFile(pFile, []byte(tc.fileJSON), 0600)

			// Verify load and startup prepare also reject bad/empty-key records cleanly:
			if tc.name != "command_snapshot_id_mismatch" {
				if _, _, lerr := getPendingSnapshotSettlement(d, "op-bad"); lerr == nil {
					t.Fatalf("%s: expected getPendingSnapshotSettlement error", tc.name)
				}
				if perr := preparePendingSettlementStorage(d); perr == nil {
					t.Fatalf("%s: expected preparePendingSettlementStorage error", tc.name)
				}
			}

			ag := &agent{
				cfg:        Config{StateDir: d, Client: client.Config{URL: srv.URL, CAFile: caFile, Project: "poc", NodeID: "node-p24"}},
				journal:    journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}},
				journalDir: d,
				pending:    map[string]protocol.OperationResult{},
			}
			cmd := protocol.Command{
				Operation: protocol.Operation{ID: "op-bad", Action: "snapshot-create", SandboxID: "sbx-p24"},
				Sandbox:   protocol.Sandbox{ID: "sbx-p24", Project: "poc", Owner: "alice", Environment: protocol.Environment{Arch: "amd64"}},
				Snapshot:  &protocol.Snapshot{SnapshotID: tc.cmdSnapID, Project: "poc", Owner: "alice", SourceSandboxID: "sbx-p24", Arch: "amd64"},
				SnapshotTicket: &protocol.SnapshotTransferTicket{
					ManifestURL: &protocol.SnapshotPresignedURL{Method: http.MethodPut, URL: srv.URL + "/v1/snapshot-objects/m", ExpiresAt: time.Now().Add(10 * time.Minute)},
					Chunks:      []protocol.SnapshotPresignedURL{{ChunkKey: snapshotSessionChunkKey, Method: http.MethodPut, URL: srv.URL + "/v1/snapshot-objects/session", ExpiresAt: time.Now().Add(10 * time.Minute)}},
					ExpiresAt:   time.Now().Add(10 * time.Minute),
				},
			}
			putCalls.Store(0)
			err := ag.exportSnapshot(ctx, rt, cmd, protocol.RuntimeState{ID: "sbx-p24", State: "running", Ready: true})
			var pErr *snapshotSettlementPersistenceError
			if !errors.As(err, &pErr) {
				t.Fatalf("%s: expected snapshotSettlementPersistenceError, got %v", tc.name, err)
			}
			if putCalls.Load() != 0 {
				t.Fatalf("%s: expected 0 PUT/open calls, got %d", tc.name, putCalls.Load())
			}
			if afterRaw, _ := os.ReadFile(pFile); string(afterRaw) != tc.fileJSON {
				t.Fatalf("%s: original file bytes changed! got %q want %q", tc.name, string(afterRaw), tc.fileJSON)
			}
		})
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
