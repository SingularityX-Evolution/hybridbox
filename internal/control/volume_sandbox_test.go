package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
)

func volumeNode(t *testing.T, f *fixture, id, name string) (volumeWriter, protocol.Sandbox) {
	t.Helper()
	p := newPairing(t, f)
	p.approve(t, f)
	en := p.exchange(t, f)
	device := pairClient(t, p, en)
	lease := acquireForTest(t, f, device)
	n := en.Node
	box := spec(n.ID, name)
	box.Runtime = "linux-firecracker"
	box.VolumeID = id
	box.Environment.Kernel = "kernel"
	box.Environment.KernelSHA256 = strings.Repeat("b", 64)
	n.Address, n.PeerKey = "transport-fixture", "test-peer"
	n.LastSeen, n.AccessVerifiedAt, n.AccessLeaseEpoch = time.Now(), time.Now(), lease.Epoch
	n.Capabilities = []protocol.Capability{{Runtime: box.Runtime, Arch: "arm64", NetworkIsolation: true, Available: true, BDS: true}}
	n.Status = &protocol.NodeStatus{Platform: "linux", Arch: "arm64", Phase: "ready", CheckedAt: time.Now(), Limits: *n.Limits, Environments: []protocol.Environment{box.Environment}}
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	return volumeWriter{protocol.VolumeLeaseRequest{InstanceID: lease.InstanceID, NodeLeaseEpoch: lease.Epoch}, n, device}, box
}

func (n volumeWriter) desired(t *testing.T, f *fixture) protocol.Desired {
	t.Helper()
	status, raw := f.request(n.http, "", "GET", fmt.Sprintf("/v1/nodes/self/commands?instance_id=%s&lease_epoch=%d", n.InstanceID, n.NodeLeaseEpoch), "", nil)
	for _, field := range []string{"AccessKey", "SecretKey", "SessionToken", "Credentials", "Authorization", "X-Amz-"} {
		if bytes.Contains(bytes.ToLower(raw), bytes.ToLower([]byte(field))) {
			t.Fatalf("unexpected bucket field %s", field)
		}
	}
	return decode[protocol.Desired](t, status, raw, 200)
}

func (n volumeWriter) command(t *testing.T, f *fixture, op protocol.Operation) protocol.Command {
	t.Helper()
	for _, c := range n.desired(t, f).Commands {
		if c.Operation.ID == op.ID {
			return c
		}
	}
	t.Fatal("missing lifecycle command")
	return protocol.Command{}
}

func (n volumeWriter) report(t *testing.T, f *fixture, op protocol.Operation, state string) {
	t.Helper()
	result := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: protocol.RuntimeState{ID: op.SandboxID, State: state, Ready: state == "running", BootID: "boot-one"}}
	status, raw := f.request(n.http, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: n.InstanceID, LeaseEpoch: n.NodeLeaseEpoch, Results: []protocol.OperationResult{result}})
	decode[protocol.ReportReceipt](t, status, raw, 200)
}

func (n volumeWriter) object(t *testing.T, f *fixture, id, key, method string, data []byte, want int) {
	t.Helper()
	req, err := http.NewRequest(method, f.http.URL+"/v1/nodes/self/volumes/"+id+"/objects/"+key, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	lease, _ := json.Marshal(n.VolumeLeaseRequest)
	req.Header.Set(bds.LeaseHeader, string(lease))
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("Range", "bytes=0-1")
	resp, err := n.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("object %s returned %d want %d: %.100s", method, resp.StatusCode, want, raw)
	}
	for name := range resp.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-") || name == "Authorization" || name == "Location" {
			t.Fatalf("upstream header %s exposed", name)
		}
	}
}

func TestVolumeReservationCleanup(t *testing.T) {
	for _, mode := range []string{"failed-create", "cancelled-create", "cancelled-start"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "operator")
			v := createTestVolume(t, f)
			a, first := volumeNode(t, f, v.ID, "first")
			b, second := volumeNode(t, f, v.ID, "second")
			f.s.cfg.VolumeObjects = func(string) (bds.ObjectBackend, error) { return bds.NewMemoryBackend(), nil }
			load := func(id string) protocol.Sandbox {
				t.Helper()
				box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", id)
				if err != nil || box.VolumeID != v.ID {
					t.Fatal("lost sandbox reference", err)
				}
				return box
			}
			queue := func(path string, body any) protocol.Operation {
				t.Helper()
				code, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes"+path, protocol.NewID("request"), body)
				return decode[protocol.Operation](t, code, raw, 202)
			}
			action := func(n volumeWriter, name string) protocol.Operation {
				t.Helper()
				return queue("/"+n.SandboxID+"/actions", protocol.ActionRequest{Action: name, ExpectedRevision: load(n.SandboxID).Revision})
			}
			op := queue("", first)
			a.SandboxID, a.WriterEpoch = op.SandboxID, 1
			if mode != "cancelled-create" {
				box := a.command(t, f, op).Sandbox
				if box.VolumeWriterEpoch != 1 {
					t.Fatal("missing initial reservation")
				}
				report := protocol.Report{InstanceID: a.InstanceID, LeaseEpoch: a.NodeLeaseEpoch}
				report.Observations = []protocol.Observation{{SandboxID: box.ID, Revision: box.Revision, Generation: box.Generation, Runtime: protocol.RuntimeState{ID: box.ID, State: "absent"}}}
				code, raw := f.request(a.http, "", "POST", "/v1/nodes/self/reports", "", report)
				decode[protocol.ReportReceipt](t, code, raw, 200)
				if load(box.ID).VolumeWriterEpoch != 1 {
					t.Fatal("transient absence lost the reservation")
				}
				for _, progress := range []string{"running", "unknown"} {
					report.Results = []protocol.OperationResult{{OperationID: op.ID, State: progress, Runtime: protocol.RuntimeState{ID: box.ID, State: "failed"}}}
					code, raw = f.request(a.http, "", "POST", "/v1/nodes/self/reports", "", report)
					decode[protocol.ReportReceipt](t, code, raw, 200)
					if load(box.ID).VolumeWriterEpoch != 1 {
						t.Fatal("unsettled startup retired the reservation", progress)
					}
				}
				state := "absent"
				if mode == "cancelled-start" {
					state = "stopped"
				}
				report.Results = []protocol.OperationResult{{OperationID: op.ID, State: "failed", Runtime: protocol.RuntimeState{ID: box.ID, State: state}}}
				code, raw = f.request(a.http, "", "POST", "/v1/nodes/self/reports", "", report)
				decode[protocol.ReportReceipt](t, code, raw, 200)
				if load(box.ID).VolumeWriterEpoch != 0 {
					t.Fatal("failed launch retained reservation")
				}
				a.post(t, f, v.ID, "claim", 409)
				if mode == "cancelled-start" {
					if err := put(f.s.store.db, "node", a.node.ID, a.node); err != nil {
						t.Fatal(err)
					}
					op = action(a, "start")
				}
			}
			if mode != "failed-create" {
				box := load(a.SandboxID)
				if box.VolumeWriterEpoch != 1 {
					t.Fatal("missing reservation before cancellation")
				}
				box.AccessRevoked = true
				if err := put(f.s.store.db, "sandbox", box.ID, box); err != nil {
					t.Fatal(err)
				}
				desired := a.desired(t, f)
				if len(desired.Commands) != 0 || len(desired.Sandboxes) != 1 || desired.Sandboxes[0].VolumeWriterEpoch != 0 {
					t.Fatal("cancelled command or grant still visible")
				}
				cancelled, err := get[protocol.Operation](f.s.store.db, "operation", op.ID)
				if err != nil || cancelled.State != "cancelled" || load(box.ID).VolumeWriterEpoch != 0 {
					t.Fatal("cancellation was not persisted", err)
				}
				a.post(t, f, v.ID, "claim", 403)
			}
			next := queue("", second)
			b.SandboxID, b.WriterEpoch = next.SandboxID, b.command(t, f, next).Sandbox.VolumeWriterEpoch
			stale := b
			stale.NodeLeaseEpoch++
			stale.post(t, f, v.ID, "claim", 409)
			if got := b.post(t, f, v.ID, "claim", 200); got.WriterEpoch != 1 {
				t.Fatal("first writer epoch consumed by failed launch")
			}
			b.report(t, f, next, "running")
			stop := action(b, "force-stop")
			stopping := b.command(t, f, stop).Sandbox
			var root string
			b.ExpectedRoot = &root
			b.post(t, f, v.ID, "release", 200)
			if mode == "failed-create" {
				obs := protocol.Observation{SandboxID: stopping.ID, Revision: stopping.Revision, Generation: stopping.Generation, Runtime: protocol.RuntimeState{ID: stopping.ID, State: "stopped"}}
				code, raw := f.request(b.http, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{InstanceID: b.InstanceID, LeaseEpoch: b.NodeLeaseEpoch, Observations: []protocol.Observation{obs}})
				decode[protocol.ReportReceipt](t, code, raw, 200)
				if load(b.SandboxID).VolumeWriterEpoch != 0 {
					t.Fatal("stop observation retained reservation")
				}
			}
			b.report(t, f, stop, "stopped")
			if load(b.SandboxID).VolumeWriterEpoch != 0 {
				t.Fatal("force-stop retained reservation")
			}
			b.post(t, f, v.ID, "claim", 409)
			remove := func(n volumeWriter) {
				t.Helper()
				op := action(n, "delete-compute")
				n.command(t, f, op)
				n.report(t, f, op, "deleted")
			}
			remove(b)
			if code, _ := f.request(f.client, f.alice, "DELETE", "/v1/volumes/"+v.ID, "", nil); code != 409 {
				t.Fatal("deleted volume still referenced by first sandbox", code)
			}
			remove(a)
			if code, raw := f.request(f.client, f.alice, "DELETE", "/v1/volumes/"+v.ID, "", nil); code != 200 {
				t.Fatal(code, string(raw))
			}
		})
	}
}

type headFailure struct {
	*countedObjects
	key   bds.Digest
	heads *atomic.Int32
}

func (h headFailure) Head(ctx context.Context, k bds.Digest) (int64, error) {
	h.heads.Add(1)
	if k == h.key {
		return 0, errors.New("storage unavailable")
	}
	return h.countedObjects.Head(ctx, k)
}

// Model a store that reports object size in the same 206 response. The
// controller must not turn that into another explicit storage HEAD.
func (h headFailure) GetRangeWithSize(ctx context.Context, k bds.Digest, off, n int64) ([]byte, int64, error) {
	data, err := h.GetRange(ctx, k, off, n)
	if err != nil {
		return nil, 0, err
	}
	size, err := h.blobs.Head(ctx, k)
	return data, size, err
}

func TestVolumeSandboxHandoff(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	other := createTestVolume(t, f)
	a, first := volumeNode(t, f, v.ID, "first")
	b, second := volumeNode(t, f, v.ID, "second")
	first.Runtime = "mac-vz"
	first.Environment.Kernel, first.Environment.KernelSHA256 = "", ""
	a.node.Status.Platform = "darwin"
	a.node.Capabilities[0].Runtime = first.Runtime
	a.node.Status.Environments = []protocol.Environment{first.Environment}
	if err := put(f.s.store.db, "node", a.node.ID, a.node); err != nil {
		t.Fatal(err)
	}
	objects := &countedObjects{blobs: bds.NewMemoryBackend()}
	var heads atomic.Int32
	unavailable := sha256.Sum256([]byte("unavailable"))
	create := func(box protocol.Sandbox, token string, want int) protocol.Operation {
		t.Helper()
		code, body := f.request(f.client, token, "POST", "/v1/sandboxes", protocol.NewID("create"), box)
		if code != want {
			t.Fatalf("create %s: %d want %d %s", box.Name, code, want, body)
		}
		if want == 202 {
			return decode[protocol.Operation](t, code, body, want)
		}
		return protocol.Operation{}
	}
	create(first, f.alice, 409)
	f.s.cfg.VolumeObjects = func(prefix string) (bds.ObjectBackend, error) {
		if prefix != "bds/"+v.Project+"/"+v.ID {
			return nil, errors.New("wrong prefix")
		}
		return headFailure{objects, unavailable, &heads}, nil
	}
	create(first, f.bob, 403)
	invalid := first
	invalid.VolumeWriterEpoch = 123
	create(invalid, f.alice, 400)
	invalid = first
	invalid.VolumeID = "vol-absent"
	create(invalid, f.alice, 404)
	invalid.VolumeID = "../escape"
	create(invalid, f.alice, 400)
	firstNode := a.node
	firstNode.Capabilities = []protocol.Capability{{Runtime: first.Runtime, Arch: "arm64", NetworkIsolation: true, Available: true}}
	if err := put(f.s.store.db, "node", a.node.ID, firstNode); err != nil {
		t.Fatal(err)
	}
	create(first, f.alice, 409)
	if err := put(f.s.store.db, "node", a.node.ID, a.node); err != nil {
		t.Fatal(err)
	}
	deleteDenied := func() {
		t.Helper()
		if code, _ := f.request(f.client, f.alice, "DELETE", "/v1/volumes/"+v.ID, "", nil); code != 409 {
			t.Fatalf("referenced volume delete: %d", code)
		}
	}
	launch := func(n *volumeWriter, box protocol.Sandbox, epoch uint64, dir string) *agent.VolumeSession {
		t.Helper()
		op := create(box, f.alice, 202)
		cmd := n.command(t, f, op)
		if cmd.Sandbox.VolumeWriterEpoch != epoch || cmd.Sandbox.VolumeID != v.ID {
			t.Fatal("missing volume binding")
		}
		if _, claimed, err := (&firecracker.Adapter{}).ClaimWarmVM(t.Context(), cmd.Sandbox); err != nil || claimed {
			t.Fatal("volume reached the warm pool")
		}
		deleteDenied()
		n.SandboxID, n.WriterEpoch = op.SandboxID, cmd.Sandbox.VolumeWriterEpoch
		binding := agent.VolumeBinding{VolumeID: v.ID, SandboxID: op.SandboxID, NodeID: n.node.ID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: epoch}
		session, err := agent.OpenRemoteVolume(t.Context(), n.control(t, f), binding, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		if session.CanInitialize() != (epoch == 1) {
			t.Fatal("invalid first-use permission")
		}
		n.report(t, f, op, "running")
		return session
	}
	stop := func(n volumeWriter, session *agent.VolumeSession, action string) {
		t.Helper()
		code, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+n.SandboxID+"/actions", protocol.NewID("stop"), protocol.ActionRequest{Action: action, ExpectedRevision: 1})
		op := decode[protocol.Operation](t, code, body, 202)
		if n.command(t, f, op).Sandbox.VolumeID != v.ID {
			t.Fatal("missing stop binding")
		}
		if err := session.Hibernate(t.Context()); err != nil {
			t.Fatal(err)
		}
		state := "stopped"
		if action == "delete-compute" {
			state = "deleted"
		}
		n.report(t, f, op, state)
		got, err := projectVolume(f.s.store.db, v.ID, v.Project)
		if err != nil || got.State != "hibernated" || got.Unsealed || got.Root == "" || got.AttachedNodeID != "" {
			t.Fatal("unclean handoff", got, err)
		}
	}
	dir := t.TempDir()
	one := launch(&a, first, 1, dir)
	create(second, f.alice, 409)
	deleteDenied()
	data := bytes.Repeat([]byte{73}, bds.PageSize)
	const offset = 16 * bds.PageSize
	// Keep the requested page at the end of a standard segment.
	if err := one.Write(t.Context(), bds.PageSize, bytes.Repeat(data, 16), false); err != nil {
		t.Fatal(err)
	}
	if err := one.Flush(); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte{29}, (1<<20)+1)
	digest := sha256.Sum256(large)
	key := hex.EncodeToString(digest[:])
	a.object(t, f, v.ID, key, "HEAD", nil, http.StatusNoContent)
	a.object(t, f, v.ID, hex.EncodeToString(unavailable[:]), "HEAD", nil, http.StatusBadGateway)
	a.object(t, f, v.ID, key, "PUT", large, 204)
	a.object(t, f, v.ID, key, "PUT", data, 400)
	a.object(t, f, v.ID, key, "DELETE", nil, 405)
	a.object(t, f, v.ID, "..%2F"+key, "GET", nil, 404)
	a.object(t, f, other.ID, key, "GET", nil, 403)
	a.post(t, f, other.ID, "claim", 403)
	bad := a
	bad.NodeLeaseEpoch++
	bad.object(t, f, v.ID, key, "PUT", large, 409)
	stop(a, one, "stop")
	deleteDenied()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	heads.Store(0)
	objects.gets.Store(0)
	objects.pages.Store(0)
	two := launch(&b, second, 2, t.TempDir())
	if objects.gets.Load() != 1 || objects.pages.Load() != 0 {
		t.Fatalf("eager reads: %d %d", objects.gets.Load(), objects.pages.Load())
	}
	t.Log("cold wake: one index GET, zero page GETs")
	a.post(t, f, v.ID, "renew", 409)
	a.post(t, f, v.ID, "cas", 409)
	a.object(t, f, v.ID, key, "PUT", large, 409)
	a.object(t, f, v.ID, key, "GET", nil, 409)
	for range 2 {
		page := make([]byte, bds.PageSize)
		if err := two.Read(t.Context(), offset, page); err != nil || !bytes.Equal(page, data) {
			t.Fatal("remote data mismatch", err)
		}
	}
	if objects.pages.Load() != 1 || heads.Load() != 1 {
		t.Fatalf("expected one index HEAD and one data GET, got %d HEADs and %d page GETs", heads.Load(), objects.pages.Load())
	}
	// Restore the probe fixture cleared by the lifecycle-only reports.
	if err := put(f.s.store.db, "node", a.node.ID, a.node); err != nil {
		t.Fatal(err)
	}
	start := func(want int) protocol.Operation {
		code, body := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+a.SandboxID+"/actions", protocol.NewID("start"), protocol.ActionRequest{Action: "start", ExpectedRevision: 2})
		if code != want {
			t.Fatalf("start: got %d want %d %s", code, want, body)
		}
		if want != 202 {
			return protocol.Operation{}
		}
		return decode[protocol.Operation](t, code, body, want)
	}
	start(409)
	stop(b, two, "delete-compute")
	deleteDenied()
	restart := start(202)
	if next := a.command(t, f, restart).Sandbox.VolumeWriterEpoch; next != 3 {
		t.Fatal("restart did not reserve next writer", next)
	}
	a.post(t, f, v.ID, "claim", 409)
	a.WriterEpoch = 3
	a.post(t, f, v.ID, "claim", 200)
}

func TestVolumePrivateConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "objects.json")
	// Generate disposable values rather than relying on any local credentials.
	marker := protocol.NewID("fixture")
	cfg := fmt.Sprintf(`{"Endpoint":"https://example.test","Region":"auto","Bucket":"test","Credentials":{"AccessKey":%q,"SecretKey":%q}}`, marker, marker)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	factory, err := LoadVolumeObjects(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = factory("bds/project/vol-test"); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadVolumeObjects(path); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatal("unsafe object configuration handling")
	}
}

func TestVolumeCacheLeaseChecks(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	n := addVolumeWriter(t, f, v.ID)
	cache, err := bds.OpenDiskCache(bds.DiskCacheOptions{Directory: filepath.Join(t.TempDir(), "cache"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	f.s.cfg.VolumeCache = cache
	store := &countedObjects{blobs: bds.NewMemoryBackend()}
	entered, resume := make(chan struct{}), make(chan struct{})
	var pause atomic.Bool
	f.s.cfg.VolumeObjects = func(prefix string) (bds.ObjectBackend, error) {
		if pause.CompareAndSwap(true, false) {
			close(entered)
			<-resume
		}
		return store, nil
	}
	n.post(t, f, v.ID, "claim", 200)
	body := []byte("verified")
	k := sha256.Sum256(body)
	key := hex.EncodeToString(k[:])
	n.object(t, f, v.ID, key, "PUT", body, 204)
	n.object(t, f, v.ID, key, "GET", nil, 206)
	if store.gets.Load() != 0 {
		t.Fatal("missed cached body")
	}
	stale := n
	stale.WriterEpoch++
	stale.object(t, f, v.ID, key, "GET", nil, 409)
	// Drop the lease after authorization but before the cached result.
	pause.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); n.object(t, f, v.ID, key, "GET", nil, 409) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("object factory did not run")
	}
	empty := ""
	release := n
	release.ExpectedRoot = &empty
	func() {
		defer close(resume)
		release.post(t, f, v.ID, "release", 200)
	}()
	<-done
	n.object(t, f, v.ID, key, "GET", nil, 409)
	if store.gets.Load() != 0 {
		t.Fatal("unexpected upstream GET")
	}
}
