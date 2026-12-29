package control

import (
	"bytes"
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

func (n volumeWriter) command(t *testing.T, f *fixture, op protocol.Operation) protocol.Command {
	t.Helper()
	status, raw := f.request(n.http, "", "GET", fmt.Sprintf("/v1/nodes/self/commands?instance_id=%s&lease_epoch=%d", n.InstanceID, n.NodeLeaseEpoch), "", nil)
	for _, field := range []string{"AccessKey", "SecretKey", "SessionToken", "Credentials", "Authorization", "X-Amz-"} {
		if bytes.Contains(bytes.ToLower(raw), bytes.ToLower([]byte(field))) {
			t.Fatalf("unexpected bucket field %s", field)
		}
	}
	desired := decode[protocol.Desired](t, status, raw, 200)
	for _, c := range desired.Commands {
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

func TestVolumeSandboxHandoff(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	other := createTestVolume(t, f)
	a, first := volumeNode(t, f, v.ID, "first")
	b, second := volumeNode(t, f, v.ID, "second")
	objects := &countedObjects{blobs: bds.NewMemoryBackend()}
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
		return objects, nil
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
	if err := one.Write(t.Context(), offset, data, false); err != nil {
		t.Fatal(err)
	}
	if err := one.Flush(); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte{29}, (1<<20)+1)
	digest := sha256.Sum256(large)
	key := hex.EncodeToString(digest[:])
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
	if objects.pages.Load() != 1 {
		t.Fatal("page cache miss")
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
