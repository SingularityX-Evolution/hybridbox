package control

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestVolumeDefaultObjects(t *testing.T) {
	f := newFixture(t, "operator")
	cfg := Config{StateDir: t.TempDir()}
	factory, err := DefaultVolumeObjects(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.s.cfg.VolumeObjects = factory
	v := createTestVolume(t, f)
	n := addVolumeWriter(t, f, v.ID)
	ctx := t.Context()
	data := bytes.Repeat([]byte("volume"), 1024)
	key := sha256.Sum256(data)
	prefix := "bds/" + v.Project + "/" + v.ID
	backend, err := factory(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = backend.Head(ctx, key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing object", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if e := backend.PutImmutable(ctx, key, data); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	if n, err := backend.Head(ctx, key); err != nil || n != int64(len(data)) {
		t.Fatal(n, err)
	}
	if got, err := backend.GetRange(ctx, key, 13, 128); err != nil || !bytes.Equal(got, data[13:141]) {
		t.Fatal("range", err)
	}
	if _, err = backend.GetRange(ctx, key, 1, int64(len(data))); err == nil {
		t.Fatal("invalid range")
	}
	if err = backend.PutImmutable(ctx, key, data[1:]); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	for _, bad := range []string{"bds/../vol-other", prefix + "/extra", "snapshots/p/vol-test"} {
		if _, e := factory(bad); e == nil {
			t.Fatal(bad)
		}
	}
	other, _ := factory("bds/other/" + v.ID)
	if _, err = other.Head(ctx, key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cross-project read", err)
	}
	if err = os.Symlink(v.Project, filepath.Join(cfg.StateDir, "bds-objects", "bds", "other")); err != nil {
		t.Fatal(err)
	}
	if _, err = other.Head(ctx, key); !errors.Is(err, bds.ErrCorrupt) {
		t.Fatal("symlink accepted", err)
	}
	// Exercise the real object proxy, manifest CAS and clean epoch retirement.
	state := t.TempDir()
	b := agent.VolumeBinding{VolumeID: v.ID, SandboxID: n.SandboxID, NodeID: n.node.ID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: 1}
	c := n.control(t, f)
	for epoch := uint64(1); epoch <= 2; epoch++ {
		b.WriterEpoch = epoch
		n.schedule(t, f, epoch)
		s, err := agent.OpenManagedRemoteVolume(ctx, c, b, state)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.CanInitialize() != (epoch == 1) {
			t.Fatal("invalid initial root authorization")
		}
		if epoch == 1 {
			if err = s.Write(ctx, 4096, data, true); err != nil {
				t.Fatal(err)
			}
		} else {
			buf := make([]byte, len(data))
			if err = s.Read(ctx, 4096, buf); err != nil || !bytes.Equal(buf, data) {
				t.Fatal("cold read", err)
			}
		}
		if err = s.Hibernate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(filepath.Join(state, "bds", v.ID)); !os.IsNotExist(err) {
			t.Fatal("epoch retained")
		}
	}
}

func TestVolumeSnapshotDefaults(t *testing.T) {
	cfg := Config{SnapshotStoreURL: "https://objects.example.test", SnapshotStoreBucket: "test", SnapshotStorePrefix: "snapshots"}
	for _, prefix := range []string{"AWS_", "HBX_SNAPSHOT_S3_"} {
		t.Run(prefix, func(t *testing.T) {
			t.Setenv(prefix+"ACCESS_KEY_ID", "test")
			t.Setenv(prefix+"SECRET_ACCESS_KEY", "test")
			factory, err := DefaultVolumeObjects(cfg)
			if err != nil {
				t.Fatal(err)
			}
			b, err := factory("bds/project/vol-first")
			if _, ok := b.(*bds.S3Backend); err != nil || !ok {
				t.Fatal("missing scoped S3 backend", err)
			}
			if _, err = factory("snapshots/project/vol-first"); err == nil {
				t.Fatal("invalid prefix")
			}
		})
	}
}

// Replaying a first claim after a lost reply or acquiring a later epoch
// must not authorize initialization, even if no root has ever been sealed.
func TestVolumeInitializationAuthority(t *testing.T) {
	f := newFixture(t, "operator")
	v := createTestVolume(t, f)
	n := addVolumeWriter(t, f, v.ID)
	claim := func(want bool) {
		t.Helper()
		code, body := f.request(n.http, "", "POST", "/v1/nodes/self/volumes/"+v.ID+"/claim", "", n.VolumeLeaseRequest)
		reply := decode[protocol.VolumeLeaseResponse](t, code, body, 200)
		if reply.NewWriter != want || reply.Root != "" || reply.Sequence != 0 {
			t.Fatal("unexpected initial authority")
		}
	}
	claim(true)
	claim(false)
	empty := ""
	n.ExpectedRoot = &empty
	n.post(t, f, v.ID, "release", 200)
	n.ExpectedRoot = nil
	n.schedule(t, f, 2)
	c := n.control(t, f)
	state := t.TempDir()
	binding := agent.VolumeBinding{NodeID: n.node.ID, VolumeID: v.ID, SandboxID: n.SandboxID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: 2}
	s, err := agent.OpenManagedRemoteVolume(t.Context(), c, binding, state)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.CanInitialize() {
		t.Fatal("unpublished later epoch can reformat")
	}
}
