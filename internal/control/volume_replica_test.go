package control

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/bdswire"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestVolumeReplicaAdmissionAndTakeover(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t, "operator")
	create := func(mode protocol.DurabilityMode, want int) protocol.Volume {
		t.Helper()
		code, body := f.request(f.client, f.alice, "POST", "/v1/volumes", "", protocol.VolumeCreateRequest{Name: "volume", SizeBytes: 64 << 20, Durability: mode})
		if code != want {
			t.Fatalf("create %s: %d %s", mode, code, body)
		}
		if code == 201 {
			return decode[protocol.Volume](t, code, body, code)
		}
		return protocol.Volume{}
	}
	create("eventual", 400)
	if create("", 201).Durability != protocol.LocalWAL {
		t.Fatal("wrong default")
	}
	v := create(protocol.ReplicatedWAL, 201)
	if v.Durability != protocol.ReplicatedWAL || v.ReplicaID != "" {
		t.Fatal(v)
	}
	a, first := volumeNode(t, f, v.ID, "first")
	b, second := volumeNode(t, f, v.ID, "second")
	objects := bds.NewMemoryBackend()
	f.s.cfg.VolumeObjects = func(string) (bds.ObjectBackend, error) { return objects, nil }
	openPeer := func() *bds.ReplicaClient {
		t.Helper()
		const token = "test-replica-access-token"
		server, err := bds.OpenReplicaServer(bds.ReplicaServerOptions{Directory: filepath.Join(t.TempDir(), "peer"), Token: token})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		endpoint := httptest.NewServer(server)
		t.Cleanup(endpoint.Close)
		peer, err := bds.NewReplicaClient(bds.ReplicaConfig{URL: endpoint.URL, Token: token, MaxReplicaRTT: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(peer.CloseIdleConnections)
		return peer
	}
	peer := openPeer()
	id, err := peer.Probe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings := agent.VolumeSettings{Replica: peer, UploadInterval: new(time.Duration)}
	launch := func(n *volumeWriter, box protocol.Sandbox, epoch uint64, want int) agent.VolumeBinding {
		t.Helper()
		code, body := f.request(f.client, f.alice, http.MethodPost, "/v1/sandboxes", protocol.NewID("create"), box)
		if code != want {
			t.Fatalf("launch got %d want %d: %s", code, want, body)
		}
		if code != 202 {
			return agent.VolumeBinding{}
		}
		op := decode[protocol.Operation](t, code, body, code)
		cmd := n.command(t, f, op)
		if cmd.Sandbox.VolumeDurability != protocol.ReplicatedWAL || cmd.Sandbox.VolumeWriterEpoch != epoch {
			t.Fatal("lost reservation")
		}
		n.SandboxID, n.WriterEpoch = op.SandboxID, epoch
		return agent.VolumeBinding{Durability: cmd.Sandbox.VolumeDurability, VolumeID: v.ID, SandboxID: n.SandboxID, NodeID: n.node.ID, WriterEpoch: epoch, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch}
	}
	enable := func(n *volumeWriter, enabled bool) {
		t.Helper()
		n.node.Capabilities[0].BDSReplica = enabled
		if err := put(f.s.store.db, "node", n.node.ID, n.node); err != nil {
			t.Fatal(err)
		}
	}
	launch(&a, first, 1, 409)
	invalid := first
	invalid.VolumeDurability = protocol.LocalWAL
	launch(&a, invalid, 1, 400)
	enable(&a, true)
	binding := launch(&a, first, 1, 202)
	control := a.control(t, f)
	if _, err := agent.OpenRemoteVolume(ctx, control, binding, t.TempDir()); !errors.Is(err, bds.ErrReplica) {
		t.Fatal("unconfigured agent reached claim", err)
	}
	reject := func(q protocol.VolumeLeaseRequest) {
		t.Helper()
		var response protocol.VolumeLeaseResponse
		err := control.Do(ctx, "POST", "/v1/nodes/self/volumes/"+v.ID+"/claim", q, &response, "")
		var api *client.Error
		if !errors.As(err, &api) || api.Status != 409 {
			t.Fatal("incompatible claim", err)
		}
	}
	q := a.VolumeLeaseRequest
	reject(q)
	q.RecoveryVersion = bdswire.RecoveryVersion
	reject(q)
	q.ReplicaID = bdswire.Encode(id)
	reject(q)
	q.ReplicaVersion = bdswire.ReplicaVersion
	enable(&a, false)
	reject(q)
	enable(&a, true)
	dir := t.TempDir()
	one, err := settings.OpenRemoteVolume(ctx, control, binding, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { one.Close() })
	q.ReplicaID = strings.Repeat("a", 64)
	reject(q)
	want := bytes.Repeat([]byte("abcdefgh"), 2*bds.PageSize)
	if err = one.Write(ctx, 0, want, false); err != nil {
		t.Fatal(err)
	}
	if err = one.Trim(ctx, bds.PageSize, bds.PageSize, true); err != nil {
		t.Fatal(err)
	}
	clear(want[bds.PageSize : 2*bds.PageSize])
	if err = one.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	f.s.mu.Lock()
	err = f.s.tx(func(tx *storeTx) error {
		old, e := projectVolume(tx, v.ID, v.Project)
		if e != nil {
			return e
		}
		old.LeaseExpiresAt = f.s.now().Add(-time.Second)
		return put(tx, volumeKind, v.ID, old)
	})
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	code, raw := f.request(f.client, f.alice, "POST", "/v1/volumes/"+v.ID+"/recover-fence", "", protocol.VolumeRecovery{WriterEpoch: 1})
	fenced := decode[protocol.Volume](t, code, raw, 200)
	if fenced.ReplicaID != bdswire.Encode(id) || fenced.Unsealed || fenced.Root != "" || fenced.Recovery != nil {
		t.Fatal("wrong takeover boundary", fenced)
	}
	enable(&b, true)
	secondBinding := launch(&b, second, 2, 202)
	secondControl := b.control(t, f)
	wrong := agent.VolumeSettings{Replica: openPeer()}
	if _, err = wrong.OpenRemoteVolume(ctx, secondControl, secondBinding, t.TempDir()); !errors.Is(err, bds.ErrFenced) {
		t.Fatal("accepted empty alternate receiver", err)
	}
	two, err := settings.OpenRemoteVolume(ctx, secondControl, secondBinding, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { two.Close() })
	got := make([]byte, len(want))
	if err = two.Read(ctx, 0, got); err != nil || !bytes.Equal(got, want) || two.CanInitialize() {
		t.Fatal("takeover", err)
	}
	if err = two.Hibernate(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := projectVolume(f.s.store.db, v.ID, v.Project)
	if err != nil || after.ReplicaID != fenced.ReplicaID || after.Root == "" || after.Sequence != 1 || after.WriterEpoch != 2 || after.State != protocol.VolumeHibernated {
		t.Fatal(after, err)
	}
	t.Log("mTLS control: legacy, missing, wrong and retired replica capabilities rejected. Epoch 2 restored 16 KiB and sealed a single inline root")
}
