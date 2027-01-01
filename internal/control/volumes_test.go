package control

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func createTestVolume(t *testing.T, f *fixture) protocol.Volume {
	t.Helper()
	code, body := f.request(f.client, f.alice, "POST", "/v1/volumes", "", protocol.VolumeCreateRequest{Name: "data", SizeBytes: 1 << 30})
	v := decode[protocol.Volume](t, code, body, 201)
	if v.Owner != "alice" || v.Project != "poc" || !protocol.ValidVolumeID(v.ID) || v.State != "available" || v.WriterEpoch != 0 || v.Unsealed {
		t.Fatal(v)
	}
	return v
}

type volumeWriter struct {
	protocol.VolumeLeaseRequest
	node protocol.Node
	http *http.Client
}

func addVolumeWriter(t *testing.T, f *fixture, id string) volumeWriter {
	t.Helper()
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	device := pairClient(t, p, en)
	l := acquireForTest(t, f, device)
	box := protocol.Sandbox{VolumeWriterEpoch: 1, VolumeID: id, Runtime: "linux-firecracker", ID: protocol.NewID("sbx"), NodeID: en.Node.ID, Project: en.Node.Project, Owner: "alice", Desired: "running"}
	if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
		t.Fatal(err)
	}
	return volumeWriter{protocol.VolumeLeaseRequest{SandboxID: box.ID, NodeLeaseEpoch: l.Epoch, InstanceID: l.InstanceID, WriterEpoch: 1}, en.Node, device}
}

// Simulate the control scheduler reserving a specific epoch for a new run.
func (n *volumeWriter) schedule(t *testing.T, f *fixture, epoch uint64) {
	t.Helper()
	box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", n.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	n.WriterEpoch = epoch
	box.VolumeWriterEpoch = epoch
	if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
		t.Fatal(err)
	}
}

func (n volumeWriter) post(t *testing.T, f *fixture, id, action string, want int) protocol.Volume {
	t.Helper()
	status, body := f.request(n.http, "", "POST", "/v1/nodes/self/volumes/"+id+"/"+action, "", n.VolumeLeaseRequest)
	if status != want {
		t.Fatalf("%s: got %d want %d: %s", action, status, want, body)
	}
	if want != 200 {
		return protocol.Volume{}
	}
	return decode[protocol.VolumeLeaseResponse](t, status, body, want).Volume
}

func TestVolumeLeases(t *testing.T) {
	f := newFixture(t, "operator")
	now := time.Now()
	f.s.now = func() time.Time { return now }
	v := createTestVolume(t, f)
	a, b := addVolumeWriter(t, f, v.ID), addVolumeWriter(t, f, v.ID)
	path := "/v1/volumes/" + v.ID
	user := func(method, path string, body any, want int) protocol.Volume {
		t.Helper()
		code, data := f.request(f.client, f.bob, method, path, "", body)
		return decode[protocol.Volume](t, code, data, want)
	}
	first := a.post(t, f, v.ID, "claim", 200)
	if first.WriterEpoch != 1 || !first.Unsealed || first.AttachedNodeID != a.node.ID || a.post(t, f, v.ID, "claim", 200) != first {
		t.Fatal(first)
	}
	b.post(t, f, v.ID, "claim", 409)
	forged := b
	forged.SandboxID = a.SandboxID
	forged.post(t, f, v.ID, "claim", 403)
	stale := a
	stale.NodeLeaseEpoch++
	stale.post(t, f, v.ID, "renew", 409)
	stale = a
	stale.InstanceID = "wrong"
	stale.post(t, f, v.ID, "renew", 409)
	now = now.Add(time.Second)
	if !a.post(t, f, v.ID, "renew", 200).LeaseExpiresAt.After(first.LeaseExpiresAt) {
		t.Fatal("lease not extended")
	}
	user("DELETE", path, nil, 409)
	user("POST", path+"/recover-fence", protocol.VolumeRecovery{WriterEpoch: 1}, 409)
	parent := ""
	a.ExpectedParentRoot = &parent
	a.NewRoot = strings.Repeat("a", 64)
	root := a.post(t, f, v.ID, "cas", 200)
	if root.Root != a.NewRoot || root.Sequence != 1 {
		t.Fatal(root)
	}
	a.post(t, f, v.ID, "cas", 409)
	a.ExpectedRoot = &parent
	a.post(t, f, v.ID, "release", 409)
	a.ExpectedRoot = &root.Root
	h := a.post(t, f, v.ID, "release", 200)
	if h.State != "hibernated" || h.Unsealed || h.AttachedNodeID != "" || h.AttachedSandboxID != "" || h.NodeLeaseEpoch != 0 {
		t.Fatal(h)
	}
	a.post(t, f, v.ID, "claim", 409)
	b.schedule(t, f, 2)
	second := b.post(t, f, v.ID, "claim", 200)
	if second.Root != root.Root || second.WriterEpoch != 2 || second.Sequence != 1 {
		t.Fatal(second)
	}
	for _, op := range []string{"renew", "cas", "release"} {
		a.post(t, f, v.ID, op, 409)
	}
	now = second.LeaseExpiresAt
	b.post(t, f, v.ID, "renew", 409)
	b.post(t, f, v.ID, "claim", 409)
	a.WriterEpoch = 3
	a.post(t, f, v.ID, "claim", 409)
	user("DELETE", path, nil, 409)
	user("POST", path+"/recover-fence", protocol.VolumeRecovery{WriterEpoch: 1}, 409)
	recovered := user("POST", path+"/recover-fence", protocol.VolumeRecovery{WriterEpoch: 2}, 200)
	if recovered.Unsealed || recovered.Root != root.Root || recovered.Sequence != 1 || recovered.AttachedNodeID != "" {
		t.Fatal(recovered)
	}
	a.post(t, f, v.ID, "claim", 409)
	a.schedule(t, f, 3)
	third := a.post(t, f, v.ID, "claim", 200)
	if third.WriterEpoch != 3 || third.Root != root.Root {
		t.Fatal(third)
	}
	b.post(t, f, v.ID, "renew", 409)
	a.post(t, f, v.ID, "release", 200)
	user("DELETE", path, nil, 409)
	for _, n := range []volumeWriter{a, b} {
		box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", n.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		box.Observed, box.Desired = "deleted", "deleted"
		if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
			t.Fatal(err)
		}
	}
	user("DELETE", path, nil, 200)
	user("GET", path, nil, 404)
}

func TestVolumeIsolation(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	project := addTenantProject(t, f, "sibling", false)
	created := tenantCall(t, f, f.alice, "poc", "POST", "/v1/volumes", protocol.VolumeCreateRequest{Name: "data", SizeBytes: 4096}, 201)
	v := decode[protocol.Volume](t, 201, created, 201)
	path := "/v1/volumes/" + v.ID
	tenantCall(t, f, f.alice, project.ID, "GET", path, nil, 404)
	tenantCall(t, f, f.alice, project.ID, "DELETE", path, nil, 404)
	tenantCall(t, f, f.alice, project.ID, "POST", path+"/recover-fence", protocol.VolumeRecovery{WriterEpoch: 1}, 404)
	if list := tenantCall(t, f, f.alice, project.ID, "GET", "/v1/volumes", nil, 200); bytes.Contains(list, []byte(v.ID)) {
		t.Fatal("cross-project listing")
	}
	tenantCall(t, f, f.bob, project.ID, "GET", path, nil, 403)
}

func TestVolumeViewerAndBounds(t *testing.T) {
	f := newFixture(t, "viewer")
	v := createTestVolume(t, f)
	for _, size := range []uint64{0, 1, 4095, 4097, protocol.MaxVolumeBytes + 4096} {
		status, _ := f.request(f.client, f.alice, "POST", "/v1/volumes", "", protocol.VolumeCreateRequest{Name: "data", SizeBytes: size})
		if status != 400 {
			t.Fatal(size, status)
		}
	}
	path := "/v1/volumes/" + v.ID
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", path, 200}, {"GET", "/v1/volumes", 200}, {"POST", "/v1/volumes", 403}, {"DELETE", path, 403}, {"POST", path + "/recover-fence", 403},
	} {
		status, body := f.request(f.client, f.bob, tc.method, tc.path, "", nil)
		if status != tc.status || status == 200 && !bytes.Contains(body, []byte(v.ID)) {
			t.Fatal(tc, status, string(body))
		}
	}
}

// Discard the successful response after the real mTLS transaction commits.
type loseCASReply struct {
	*client.Client
	dropped atomic.Bool
}

func (c *loseCASReply) Do(ctx context.Context, method, path string, in, out any, key string) error {
	err := c.Client.Do(ctx, method, path, in, out, key)
	if err == nil && strings.HasSuffix(path, "/cas") && c.dropped.CompareAndSwap(false, true) {
		*out.(*protocol.VolumeLeaseResponse) = protocol.VolumeLeaseResponse{}
		return io.ErrUnexpectedEOF
	}
	return err
}

func (n volumeWriter) control(t *testing.T, f *fixture) *client.Client {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cert := n.http.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(client.Config{URL: f.http.URL, NodeID: n.node.ID, Project: n.node.Project, CAFile: write("ca", f.s.caPEM),
		CertFile: write("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		KeyFile:  write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

type countedObjects struct {
	bds.ManifestStore
	blobs *bds.ReferenceBackend
	gets  atomic.Int32
	pages atomic.Int32
}

func (o *countedObjects) Head(ctx context.Context, k bds.Digest) (int64, error) {
	return o.blobs.Head(ctx, k)
}
func (o *countedObjects) PutImmutable(ctx context.Context, k bds.Digest, data []byte) error {
	return o.blobs.PutImmutable(ctx, k, data)
}
func (o *countedObjects) GetRange(ctx context.Context, k bds.Digest, off, n int64) ([]byte, error) {
	o.gets.Add(1)
	if off > 0 && n == bds.PageSize {
		o.pages.Add(1)
	}
	return o.blobs.GetRange(ctx, k, off, n)
}

func TestVolumeColdWake(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	a, b := addVolumeWriter(t, f, v.ID), addVolumeWriter(t, f, v.ID)
	b.schedule(t, f, 2)
	ctx := t.Context()
	blobs := bds.NewMemoryBackend()
	open := func(n volumeWriter, c agent.VolumeControl, dir string) (*agent.VolumeSession, *countedObjects) {
		t.Helper()
		binding := agent.VolumeBinding{VolumeID: v.ID, NodeID: n.node.ID, SandboxID: n.SandboxID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: n.WriterEpoch}
		objects := &countedObjects{blobs: blobs}
		session, err := agent.OpenVolume(ctx, c, binding, dir, func(m bds.ManifestStore) (bds.ObjectBackend, error) {
			objects.ManifestStore = m
			return objects, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session, objects
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	readVolume := func() protocol.Volume {
		code, data := f.request(f.client, f.alice, "GET", "/v1/volumes/"+v.ID, "", nil)
		return decode[protocol.Volume](t, code, data, 200)
	}
	dir := t.TempDir()
	one, _ := open(a, a.control(t, f), dir)
	data := bytes.Repeat([]byte{0x5a}, bds.PageSize)
	off := v.SizeBytes - bds.PageSize
	// Keep the last page in a segment to exercise range coalescing on wake.
	check(one.Volume.Write(ctx, 0, bytes.Repeat([]byte{1}, 15*bds.PageSize), false))
	check(one.Volume.Write(ctx, off, data, false))
	check(one.Volume.Flush())
	root, err := one.Volume.Seal(ctx)
	check(err)
	check(one.Hibernate(ctx))
	first := readVolume()
	if first.Root != hex.EncodeToString(root[:]) || first.Sequence != 1 || first.Unsealed {
		t.Fatal(first)
	}
	check(os.RemoveAll(dir))
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("writer A still present")
	}
	lost := &loseCASReply{Client: b.control(t, f)}
	two, o := open(b, lost, t.TempDir())
	if o.gets.Load() != 1 || o.pages.Load() != 0 {
		t.Fatal("eager reads", o.gets.Load(), o.pages.Load())
	}
	t.Logf("cold open: %d index GET, %d page GETs", o.gets.Load(), o.pages.Load())
	hole := make([]byte, bds.PageSize)
	check(two.Volume.Read(ctx, 15*bds.PageSize, hole))
	if !bytes.Equal(hole, make([]byte, bds.PageSize)) || o.gets.Load() != 1 {
		t.Fatal("hole fetched")
	}
	start := make(chan struct{})
	var readers sync.WaitGroup
	for range 16 {
		readers.Go(func() {
			<-start
			page := make([]byte, bds.PageSize)
			if err := two.Volume.Read(ctx, off, page); err != nil || !bytes.Equal(page, data) {
				t.Errorf("cold read: %v", err)
			}
		})
	}
	close(start)
	readers.Wait()
	if o.pages.Load() != 1 || o.gets.Load() != 2 {
		t.Fatal("duplicate page fetch", o.gets.Load())
	}
	t.Log("16 readers: one verified page range GET")
	a.post(t, f, v.ID, "renew", 409)
	a.ExpectedParentRoot = &first.Root
	a.NewRoot = strings.Repeat("a", 64)
	a.post(t, f, v.ID, "cas", 409)
	check(two.Volume.Write(ctx, 2*bds.PageSize, []byte("second"), true))
	check(two.Hibernate(ctx))
	second := readVolume()
	if !lost.dropped.Load() || second.Root == first.Root || second.Sequence != 2 || second.WriterEpoch != 2 || second.Unsealed {
		t.Fatal(second)
	}
	t.Logf("lost CAS reply reconciled, sequence %d, roots %s -> %s", second.Sequence, first.Root, second.Root)
}

func TestVolumeClaimContention(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	a, b := addVolumeWriter(t, f, v.ID), addVolumeWriter(t, f, v.ID)
	path := "/v1/nodes/self/volumes/" + v.ID + "/claim"
	start := make(chan struct{})
	results := make(chan int, 2)
	for _, n := range []volumeWriter{a, b} {
		go func() {
			<-start
			code, _ := f.request(n.http, "", "POST", path, "", n.VolumeLeaseRequest)
			results <- code
		}()
	}
	close(start)
	first, second := <-results, <-results
	if (first != 200 || second != 409) && (first != 409 || second != 200) {
		t.Fatal(first, second)
	}
	got, err := projectVolume(f.s.store.db, v.ID, v.Project)
	if err != nil || got.WriterEpoch != 1 || !got.Unsealed {
		t.Fatal(got, err)
	}
	writer := a
	if got.AttachedNodeID == b.node.ID {
		writer = b
	}
	binding := agent.VolumeBinding{VolumeID: v.ID, NodeID: writer.node.ID, SandboxID: writer.SandboxID, InstanceID: writer.InstanceID, NodeLeaseEpoch: writer.NodeLeaseEpoch, WriterEpoch: 1}
	session, err := agent.OpenVolume(t.Context(), writer.control(t, f), binding, t.TempDir(), func(m bds.ManifestStore) (bds.ObjectBackend, error) {
		return &countedObjects{ManifestStore: m, blobs: bds.NewMemoryBackend()}, nil
	})
	if session != nil {
		_ = session.Close()
	}
	if !errors.Is(err, bds.ErrConflict) {
		t.Fatalf("active writer initialized a second WAL: %v", err)
	}
}
