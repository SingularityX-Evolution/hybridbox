package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/bdswire"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// VolumeBinding pins a writer to the exact execution lease and sandbox.
// WriterEpoch is the catalog's last epoch plus one, or the exact epoch of
// the same live session when reopening its WAL.
type VolumeBinding struct {
	Durability                              protocol.DurabilityMode
	VolumeID, NodeID, SandboxID, InstanceID string
	NodeLeaseEpoch                          int64
	WriterEpoch                             uint64
}

type VolumeControl interface {
	Do(context.Context, string, string, any, any, string) error
}

type remoteManifest struct {
	replicaID bds.Digest
	binding   VolumeBinding
	control   VolumeControl
	size      uint64
	fresh     bool
	fence     *bds.LeaseFence
}

var _ bds.ManifestStore = (*remoteManifest)(nil)

func (m *remoteManifest) request() protocol.VolumeLeaseRequest {
	b := m.binding
	q := protocol.VolumeLeaseRequest{RecoveryVersion: bdswire.RecoveryVersion, InstanceID: b.InstanceID, NodeLeaseEpoch: b.NodeLeaseEpoch, SandboxID: b.SandboxID, WriterEpoch: b.WriterEpoch}
	if b.Durability == protocol.ReplicatedWAL {
		q.ReplicaID, q.ReplicaVersion = bdswire.Encode(m.replicaID), bdswire.ReplicaVersion
	}
	return q
}

func (m *remoteManifest) revoke() error {
	if m.fence != nil {
		m.fence.Revoke()
	}
	return bds.ErrFenced
}

func (m *remoteManifest) call(ctx context.Context, action string, q protocol.VolumeLeaseRequest) (protocol.VolumeLeaseResponse, error) {
	b := m.binding
	var r protocol.VolumeLeaseResponse
	if m.fence != nil && m.fence.CheckWrite(b.WriterEpoch) != nil {
		return r, m.revoke()
	}
	err := m.control.Do(ctx, http.MethodPost, "/v1/nodes/self/volumes/"+url.PathEscape(b.VolumeID)+"/"+action, q, &r, "")
	if err != nil {
		var api *client.Error
		if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 && api.Status != 429 {
			return r, m.revoke()
		}
		return r, err
	}
	if _, err := bdswire.Manifest(r.Volume); err != nil || r.ID != b.VolumeID || r.WriterEpoch != b.WriterEpoch ||
		r.Durability.Normalized() != b.Durability.Normalized() ||
		(b.Durability == protocol.ReplicatedWAL && (r.ReplicaVersion != bdswire.ReplicaVersion || r.ReplicaID != bdswire.Encode(m.replicaID))) ||
		((r.Recovery != nil || b.Durability == protocol.ReplicatedWAL) && r.RecoveryVersion != bdswire.RecoveryVersion) || (m.size != 0 && r.SizeBytes != m.size) {
		return r, m.revoke()
	}
	if action == "release" {
		if r.Recovery != nil || r.State != protocol.VolumeHibernated || r.Root != *q.ExpectedRoot || r.Unsealed || r.AttachedNodeID != "" {
			return r, m.revoke()
		}
		return r, nil
	}
	if r.State != protocol.VolumeAttached || !r.Unsealed || r.NodeLeaseEpoch != b.NodeLeaseEpoch ||
		r.AttachedNodeID != b.NodeID || r.AttachedSandboxID != b.SandboxID || r.ServerTime.IsZero() ||
		!r.ServerTime.Before(r.LeaseExpiresAt) || r.LeaseExpiresAt.Sub(r.ServerTime) > 30*time.Second {
		return r, m.revoke()
	}
	if m.fence != nil && m.fence.CheckWrite(b.WriterEpoch) != nil {
		return r, m.revoke()
	}
	return r, nil
}

func (m *remoteManifest) Current(ctx context.Context, id string) (bds.Manifest, error) {
	if id != m.binding.VolumeID {
		return bds.Manifest{}, bds.ErrConflict
	}
	r, err := m.call(ctx, "claim", m.request())
	if err != nil {
		return bds.Manifest{}, err
	}
	return bdswire.Manifest(r.Volume)
}

func (m *remoteManifest) Claim(ctx context.Context, id string, size, epoch uint64, create bool) (bds.Manifest, error) {
	if m.binding.Durability == protocol.ReplicatedWAL {
		return bds.Manifest{}, bds.ErrConflict
	}
	return m.claim(ctx, id, size, epoch, create)
}

func (m *remoteManifest) ClaimReplica(ctx context.Context, id string, size, epoch uint64, create bool, peer bds.Digest) (bds.Manifest, error) {
	if m.binding.Durability != protocol.ReplicatedWAL || peer == (bds.Digest{}) || peer != m.replicaID {
		return bds.Manifest{}, bds.ErrConflict
	}
	return m.claim(ctx, id, size, epoch, create)
}

func (m *remoteManifest) claim(ctx context.Context, id string, size, epoch uint64, create bool) (bds.Manifest, error) {
	if !m.fresh || create || size != m.size || epoch != m.binding.WriterEpoch {
		return bds.Manifest{}, bds.ErrConflict
	}
	return m.Current(ctx, id)
}

func (m *remoteManifest) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root bds.Digest) error {
	return m.CompareAndSwapHead(ctx, id, bds.Manifest{ID: sha256.Sum256([]byte(id)), Size: m.size, WriterEpoch: epoch, Root: parent}, root, bds.RecoveryHead{})
}

func (m *remoteManifest) CompareAndSwapHead(ctx context.Context, id string, before bds.Manifest, root bds.Digest, next bds.RecoveryHead) error {
	if id != m.binding.VolumeID || before.ID != sha256.Sum256([]byte(id)) || before.Size != m.size || before.WriterEpoch != m.binding.WriterEpoch ||
		before.ReplicaID != m.replicaID || !next.Valid(before.WriterEpoch) || !before.Recovery.Valid(before.WriterEpoch) {
		return bds.ErrConflict
	}
	q := m.request()
	parent, tip := bdswire.Encode(before.Root), bdswire.Encode(before.Recovery.Tip())
	q.ExpectedParentRoot = &parent
	if before.Recovery.Count != 0 || next.Count != 0 {
		q.ExpectedLogTip = &tip
	}
	action := "cas"
	if next.Count != 0 {
		if root != before.Root || next.Epoch != before.WriterEpoch {
			return bds.ErrConflict
		}
		action, q.NewLog = "wal", bdswire.Log(next)
	} else {
		if before.Root == root || root == (bds.Digest{}) {
			return bds.ErrConflict
		}
		q.NewRoot = bdswire.Encode(root)
	}
	expected := before
	expected.Root, expected.Recovery = root, next
	r, err := m.call(ctx, action, q)
	if err == nil {
		got, e := bdswire.Manifest(r.Volume)
		if e != nil || got != expected {
			return m.revoke()
		}
		return nil
	}
	// Never replay an ambiguous mutation. A fresh read under the same
	// live binding must report exactly the intended root and log suffix.
	if errors.Is(err, bds.ErrFenced) || ctx.Err() != nil {
		return err
	}
	current, probeErr := m.Current(ctx, id)
	if probeErr == nil && current == expected {
		return nil
	}
	return errors.Join(err, probeErr)
}

// Start each monotonic interval before sending the request. Subtract the
// entire round trip, including any server queueing, from the returned TTL.
func (m *remoteManifest) renew(ctx context.Context, deadline time.Time, done chan<- struct{}) {
	defer close(done)
	defer m.fence.Revoke()
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		timer := time.NewTimer(max(left/3, min(100*time.Millisecond, left)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if time.Until(deadline) <= 0 {
			return
		}
		request, cancel := context.WithDeadline(ctx, deadline)
		start := time.Now()
		r, err := m.call(request, "renew", m.request())
		cancel()
		if errors.Is(err, bds.ErrFenced) || ctx.Err() != nil || time.Until(deadline) <= 0 {
			return
		}
		if err != nil {
			continue
		}
		next := start.Add(r.LeaseExpiresAt.Sub(r.ServerTime))
		// A renewal capped by the same node lease can have no extension.
		if next.Sub(deadline) < time.Millisecond {
			continue
		}
		if m.fence.Renew(m.binding.WriterEpoch, time.Until(next)) != nil {
			return
		}
		deadline = next
	}
}

// VolumeSession owns the renewal loop and one local mount. Close abandons
// the writer without authorizing takeover. Hibernate is the clean handoff.
type VolumeSession struct {
	*bds.Volume
	initialize bool
	authority  *remoteManifest
	closeIdle  func()
	retire     func()
	cancel     context.CancelFunc
	done       chan struct{}
	mu         sync.Mutex
	closed     bool
}

// OpenRemoteVolume binds both metadata and immutable I/O to the same
// device certificate and writer lease. The node has no bucket credentials.
func OpenRemoteVolume(ctx context.Context, c *client.Client, b VolumeBinding, dir string) (*VolumeSession, error) {
	return VolumeSettings{}.openRemoteVolume(ctx, c, b, dir, nil)
}

// OpenRemoteVolume uses the configured replica only for an explicitly
// replicated binding reserved by the controller.
func (settings VolumeSettings) OpenRemoteVolume(ctx context.Context, c *client.Client, b VolumeBinding, dir string) (*VolumeSession, error) {
	return settings.openRemoteVolume(ctx, c, b, dir, nil)
}

func (settings VolumeSettings) openRemoteVolume(ctx context.Context, c *client.Client, b VolumeBinding, dir string, cache *bds.DiskCache) (*VolumeSession, error) {
	if c == nil {
		return nil, bds.ErrRange
	}
	return settings.openVolume(ctx, c, b, dir, func(store bds.ManifestStore) (bds.ObjectBackend, error) {
		m := store.(*remoteManifest)
		lease, err := json.Marshal(m.request())
		if err != nil {
			return nil, err
		}
		do := c.DoVolumeObject
		if b.Durability == protocol.ReplicatedWAL {
			do = func(req *http.Request) (*http.Response, error) {
				req.Header.Set(protocol.VolumeReplicaHeader, "1")
				req.Header.Set(protocol.VolumeRecoveryHeader, "1")
				return c.DoVolumeObject(req)
			}
		}
		proxy := &bds.ProxyBackend{ManifestStore: store, Path: "/v1/nodes/self/volumes/" + url.PathEscape(b.VolumeID) + "/objects", Lease: string(lease), Do: do, Revoke: func() { m.revoke() }}
		return cache.Wrap(proxy, b.NodeID+"/"+b.VolumeID), nil
	})
}

// OpenVolume takes the lifetime context of the session. The factory must
// delegate all head operations to the supplied store.
func OpenVolume(ctx context.Context, c VolumeControl, b VolumeBinding, dir string, backend func(bds.ManifestStore) (bds.ObjectBackend, error)) (*VolumeSession, error) {
	return VolumeSettings{}.openVolume(ctx, c, b, dir, backend)
}

func (settings VolumeSettings) openVolume(ctx context.Context, c VolumeControl, b VolumeBinding, dir string, backend func(bds.ManifestStore) (bds.ObjectBackend, error)) (session *VolumeSession, err error) {
	if !b.Durability.Valid() || !protocol.ValidVolumeID(b.VolumeID) || !protocol.ValidID(b.NodeID) || !protocol.ValidID(b.SandboxID) || !protocol.ValidID(b.InstanceID) || b.NodeLeaseEpoch < 1 || b.WriterEpoch == 0 || dir == "" || backend == nil || c == nil {
		return nil, bds.ErrRange
	}
	m := &remoteManifest{binding: b, control: c}
	if b.Durability == protocol.ReplicatedWAL {
		// Refuse a missing, unauthorized or slow receiver before consuming
		// the writer grant. Open independently checks it at the engine edge.
		m.replicaID, err = settings.Replica.Probe(ctx)
		if err != nil {
			return nil, err
		}
	}
	objects, err := backend(m)
	if err != nil {
		return nil, err
	}
	if objects == nil {
		return nil, bds.ErrRange
	}
	// The factory owns a per-session transport. Leave the shared control
	// client alone and drain the object pool only after its last operation.
	closeIdle := func() {}
	if pool, ok := objects.(interface{ CloseIdleConnections() }); ok {
		closeIdle = pool.CloseIdleConnections
	}
	defer func() {
		if session == nil {
			closeIdle()
		}
	}()
	start := time.Now()
	r, err := m.call(ctx, "claim", m.request())
	if err != nil {
		return nil, err
	}
	deadline := start.Add(r.LeaseExpiresAt.Sub(r.ServerTime))
	m.size, m.fresh = r.SizeBytes, r.NewWriter
	m.fence = bds.NewLeaseFence(b.WriterEpoch, time.Until(deadline))
	lifetime, cancel := context.WithCancel(ctx)
	s := &VolumeSession{authority: m, cancel: cancel, done: make(chan struct{}), closeIdle: closeIdle}
	go m.renew(lifetime, deadline, s.done)
	interval := settings.UploadInterval
	legacy := r.RecoveryVersion != bdswire.RecoveryVersion
	if legacy {
		interval = new(time.Duration)
	}
	v, err := bds.Open(ctx, bds.Options{
		Durability: bds.DurabilityMode(b.Durability), Replica: settings.Replica,
		Backend: objects, Directory: dir, VolumeID: b.VolumeID, Size: m.size, WriterEpoch: b.WriterEpoch, Fence: m.fence,
		MicroSegmentInterval: interval, MicroSegmentBytes: settings.SegmentBytes, MaxMicroSegments: settings.SegmentLimit,
		DisableInline: legacy || settings.ClassicRoots,
		// Bound unsealed memory to 128 MiB. Checkpoint by 96 MiB of dirty
		// pages or 192 MiB of WAL, leaving headroom for an NBD request.
		CachePages: (128 << 20) / bds.PageSize, MaxWALBytes: 256 << 20, AutoSeal: true,
	})
	if err != nil {
		cancel()
		<-s.done
		return nil, err
	}
	s.Volume = v
	s.initialize = r.NewWriter && r.Recovery == nil && r.WriterEpoch == 1 && r.Root == "" && r.Sequence == 0
	return s, nil
}

func (s *VolumeSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	defer s.closeIdle()
	s.cancel()
	<-s.done
	return s.Volume.Close()
}

func (s *VolumeSession) Hibernate(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return bds.ErrFenced
	}
	s.closed = true
	defer s.closeIdle()
	defer func() { s.cancel(); <-s.done }()
	root, err := s.Volume.SealAndClose(ctx)
	if err != nil {
		return err
	}
	q := s.authority.request()
	expected := bdswire.Encode(root)
	q.ExpectedRoot = &expected
	if _, err = s.authority.call(ctx, "release", q); err != nil {
		return err
	}
	if s.retire != nil {
		s.retire()
	}
	return nil
}

func (s *VolumeSession) CanInitialize() bool { return s.initialize }

func (s *VolumeSession) Size() uint64 { return s.authority.size }

func (a *agent) withVolume(ctx context.Context, c protocol.Command) context.Context {
	a.mu.RLock()
	lifetime, lease := a.runContext, a.lease
	a.mu.RUnlock()
	b := c.Sandbox
	binding := VolumeBinding{Durability: b.VolumeDurability, VolumeID: b.VolumeID, NodeID: b.NodeID, SandboxID: b.ID, InstanceID: a.instanceID, NodeLeaseEpoch: lease.Epoch, WriterEpoch: b.VolumeWriterEpoch}
	open := func() (*VolumeSession, error) {
		if b.NodeID != a.cfg.Client.NodeID || !protocol.ValidVolumeID(b.VolumeID) || !protocol.VolumeRuntime(b.Runtime) || lease.InstanceID != a.instanceID || b.VolumeWriterEpoch == 0 || !a.current(c) {
			return nil, bds.ErrFenced
		}
		return openManagedVolume(a.cfg.StateDir, binding, func(dir string) (*VolumeSession, error) {
			return a.cfg.Volumes.openRemoteVolume(lifetime, a.control, binding, dir, a.volumeCache)
		})
	}
	if b.Runtime == "mac-vz" {
		return macvz.WithVolume(ctx, lifetime, b, func() (macvz.RemoteSession, error) { return open() })
	}
	return firecracker.WithVolume(ctx, lifetime, func() (firecracker.RemoteSession, error) { return open() })
}

// OpenManagedRemoteVolume retires only the agent-owned epoch after release.
func OpenManagedRemoteVolume(ctx context.Context, c *client.Client, b VolumeBinding, stateDir string) (*VolumeSession, error) {
	return openManagedVolume(stateDir, b, func(dir string) (*VolumeSession, error) { return OpenRemoteVolume(ctx, c, b, dir) })
}

// Only agent-owned epoch directories can be retired. Callers of OpenVolume
// may supply other directories whose contents must survive a handoff.
func openManagedVolume(stateDir string, b VolumeBinding, open func(string) (*VolumeSession, error)) (*VolumeSession, error) {
	if !protocol.ValidVolumeID(b.VolumeID) || b.WriterEpoch == 0 {
		return nil, bds.ErrRange
	}
	dir := stateDir
	epoch := strconv.FormatUint(b.WriterEpoch, 10)
	var info os.FileInfo
	var err error
	for _, part := range []string{"bds", b.VolumeID, epoch} {
		child := filepath.Join(dir, part)
		if err := os.Mkdir(child, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err = os.Lstat(child)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return nil, bds.ErrRange
		}
		if err = runtimeutil.SyncDir(dir); err != nil {
			return nil, err
		}
		dir = child
	}
	s, err := open(dir)
	if err != nil {
		return nil, err
	}
	s.retire = func() {
		// Release is already committed. Leave unexpected local state alone
		// and never turn a cleanup error into a failed handoff.
		root, err := os.OpenRoot(filepath.Join(stateDir, "bds"))
		if err == nil {
			defer root.Close()
			name := filepath.Join(b.VolumeID, epoch)
			if current, err := root.Lstat(name); err == nil && os.SameFile(info, current) && root.RemoveAll(name) == nil {
				_ = root.Remove(b.VolumeID) // Only succeeds if no other epoch remains.
				return
			}
		}
		log.Printf("volume_cleanup_incomplete volume=%s epoch=%d", b.VolumeID, b.WriterEpoch)
	}
	return s, nil
}
