package control

import (
	"bytes"
	"errors"
	"net/http"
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

func TestVolumeRecoveryHandoff(t *testing.T) {
	f := newFixture(t, "operator")
	ctx := t.Context()
	v := createTestVolume(t, f)
	a, b := addVolumeWriter(t, f, v.ID), addVolumeWriter(t, f, v.ID)
	b.schedule(t, f, 2)
	factory, err := DefaultVolumeObjects(Config{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	f.s.cfg.VolumeObjects = factory
	cache, err := bds.OpenDiskCache(bds.DiskCacheOptions{Directory: filepath.Join(t.TempDir(), "cache"), MaxBytes: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	f.s.cfg.VolumeCache = cache
	open := func(n volumeWriter, dir string) *agent.VolumeSession {
		t.Helper()
		binding := agent.VolumeBinding{VolumeID: v.ID, NodeID: n.node.ID, SandboxID: n.SandboxID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: n.WriterEpoch}
		s, err := agent.OpenRemoteVolume(ctx, n.control(t, f), binding, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	load := func() protocol.Volume {
		t.Helper()
		code, raw := f.request(f.client, f.alice, "GET", "/v1/volumes/"+v.ID, "", nil)
		return decode[protocol.Volume](t, code, raw, 200)
	}
	dir := t.TempDir()
	one := open(a, dir)
	data := bytes.Repeat([]byte("recovery"), (2<<20)/8)
	if err := one.Write(ctx, 0, data, false); err != nil {
		t.Fatal(err)
	}
	if err := one.Trim(ctx, bds.PageSize, bds.PageSize, false); err != nil {
		t.Fatal(err)
	}
	clear(data[bds.PageSize : 2*bds.PageSize])
	if err := one.Write(ctx, 77, []byte("patch"), false); err != nil {
		t.Fatal(err)
	}
	copy(data[77:], "patch")
	if err := one.Flush(); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(12 * time.Second)
	var durable protocol.Volume
	for {
		durable = load()
		if durable.Recovery != nil && durable.Recovery.LastSeq == 3 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("recovery state not persisted: %+v", durable)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if durable.Root != "" || durable.Sequence != 0 || len(durable.Recovery.Segments) < 2 || durable.Recovery.WriterEpoch != 1 {
		t.Fatal("log publication changed root", durable)
	}
	control := a.control(t, f)
	reject := func(n volumeWriter, action string) {
		t.Helper()
		var out protocol.VolumeLeaseResponse
		err := control.Do(ctx, "POST", "/v1/nodes/self/volumes/"+v.ID+"/"+action, n.VolumeLeaseRequest, &out, "")
		var api *client.Error
		if !errors.As(err, &api) || api.Status != http.StatusConflict {
			t.Fatalf("expected fenced %s, got %v", action, err)
		}
	}
	a.RecoveryVersion = bdswire.RecoveryVersion
	empty := ""
	a.ExpectedRoot = &empty
	reject(a, "release")
	tip := durable.Recovery.Segments[len(durable.Recovery.Segments)-1]
	bad := a
	bad.ExpectedParentRoot, bad.ExpectedLogTip = &empty, &tip
	bad.NewRoot = strings.Repeat("a", 64)
	reject(bad, "cas") // no such root at the authoritative store
	bad.NewRoot = ""
	proposed := *durable.Recovery
	proposed.LastSeq++
	proposed.Segments = append(append([]string(nil), proposed.Segments...), strings.Repeat("b", 64))
	bad.NewLog = &proposed
	reject(bad, "wal") // nonexistent recovery object
	bad.ExpectedLogTip = &empty
	reject(bad, "wal") // stale head
	if err := one.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	// Simulate the expiry of this writer alone, leaving the successor's
	// independent node lease valid.
	f.s.mu.Lock()
	err = f.s.tx(func(tx *storeTx) error {
		current, e := projectVolume(tx, v.ID, v.Project)
		if e != nil {
			return e
		}
		current.LeaseExpiresAt = f.s.now().Add(-time.Second)
		return put(tx, volumeKind, v.ID, current)
	})
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	code, raw := f.request(f.client, f.alice, "POST", "/v1/volumes/"+v.ID+"/recover-fence", "", protocol.VolumeRecovery{WriterEpoch: 1})
	fenced := decode[protocol.Volume](t, code, raw, http.StatusOK)
	if fenced.Unsealed || fenced.Recovery == nil || fenced.Recovery.LastSeq != 3 {
		t.Fatal("lost durable suffix on recovery fence")
	}
	b.post(t, f, v.ID, "claim", 409) // legacy writers must not ignore this suffix
	two := open(b, t.TempDir())
	if two.CanInitialize() {
		t.Fatal("recovery allowed fresh formatting")
	}
	buf := make([]byte, len(data))
	if err := two.Read(ctx, 0, buf); err != nil || !bytes.Equal(buf, data) {
		t.Fatal("remote replay failed", err)
	}
	a.object(t, f, v.ID, tip, "GET", nil, 409)
	reject(bad, "wal")
	if err := two.Hibernate(ctx); err != nil {
		t.Fatal(err)
	}
	after := load()
	if after.Recovery != nil || after.Root == "" || after.Sequence != 1 || after.WriterEpoch != 2 || after.Unsealed || after.State != protocol.VolumeHibernated {
		t.Fatal("non-atomic log retirement", after)
	}
	t.Logf("mTLS recovery: %d objects, seq 3 at genesis, %d bytes reconciled by epoch 2, root sequence %d", len(durable.Recovery.Segments), len(data), after.Sequence)
}
