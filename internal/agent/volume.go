package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/sbd"
)

// VolumeBinding pins a writer to the exact execution lease and sandbox.
// WriterEpoch is the catalog's last epoch plus one, or the exact epoch of
// the same live session when reopening its WAL.
type VolumeBinding struct {
	VolumeID, NodeID, SandboxID, InstanceID string
	NodeLeaseEpoch                          int64
	WriterEpoch                             uint64
}

type VolumeControl interface {
	Do(context.Context, string, string, any, any, string) error
}

type remoteManifest struct {
	binding VolumeBinding
	control VolumeControl
	size    uint64
	fresh   bool
	fence   *sbd.LeaseFence
}

var _ sbd.ManifestStore = (*remoteManifest)(nil)

func (m *remoteManifest) request() protocol.VolumeLeaseRequest {
	b := m.binding
	return protocol.VolumeLeaseRequest{InstanceID: b.InstanceID, NodeLeaseEpoch: b.NodeLeaseEpoch, SandboxID: b.SandboxID, WriterEpoch: b.WriterEpoch}
}

func (m *remoteManifest) revoke() error {
	if m.fence != nil {
		m.fence.Revoke()
	}
	return sbd.ErrFenced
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
	if r.ID != b.VolumeID || r.WriterEpoch != b.WriterEpoch || !protocol.ValidVolumeRoot(r.Root) ||
		(r.Root == "") != (r.Sequence == 0) || r.SizeBytes == 0 || r.SizeBytes%4096 != 0 || r.SizeBytes > protocol.MaxVolumeBytes || (m.size != 0 && r.SizeBytes != m.size) {
		return r, m.revoke()
	}
	if action == "release" {
		if r.State != protocol.VolumeHibernated || r.Root != *q.ExpectedRoot || r.Unsealed || r.AttachedNodeID != "" {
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

func (m *remoteManifest) Current(ctx context.Context, id string) (sbd.Manifest, error) {
	if id != m.binding.VolumeID {
		return sbd.Manifest{}, sbd.ErrConflict
	}
	r, err := m.call(ctx, "claim", m.request())
	if err != nil {
		return sbd.Manifest{}, err
	}
	result := sbd.Manifest{ID: sha256.Sum256([]byte(id)), WriterEpoch: r.WriterEpoch, Size: r.SizeBytes}
	if r.Root != "" {
		_, err = hex.Decode(result.Root[:], []byte(r.Root))
	}
	return result, err
}

func (m *remoteManifest) Claim(ctx context.Context, id string, size, epoch uint64, create bool) (sbd.Manifest, error) {
	if !m.fresh || create || size != m.size || epoch != m.binding.WriterEpoch {
		return sbd.Manifest{}, sbd.ErrConflict
	}
	return m.Current(ctx, id)
}

func encodedRoot(d sbd.Digest) string {
	if d == (sbd.Digest{}) {
		return ""
	}
	return hex.EncodeToString(d[:])
}

func (m *remoteManifest) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root sbd.Digest) error {
	if id != m.binding.VolumeID || epoch != m.binding.WriterEpoch || parent == root || root == (sbd.Digest{}) {
		return sbd.ErrConflict
	}
	q := m.request()
	p := encodedRoot(parent)
	q.ExpectedParentRoot, q.NewRoot = &p, encodedRoot(root)
	r, err := m.call(ctx, "cas", q)
	if err == nil {
		if r.Root != q.NewRoot {
			return m.revoke()
		}
		return nil
	}
	// A dropped response is ambiguous. Never replay the CAS or count a
	// newer writer's identical bytes as confirmation of this publication.
	if errors.Is(err, sbd.ErrFenced) || ctx.Err() != nil {
		return err
	}
	current, probeErr := m.Current(ctx, id)
	if probeErr == nil && current.Root == root {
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
		if errors.Is(err, sbd.ErrFenced) || ctx.Err() != nil || time.Until(deadline) <= 0 {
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
	Volume    *sbd.Volume
	authority *remoteManifest
	closeIdle func()
	cancel    context.CancelFunc
	done      chan struct{}
	mu        sync.Mutex
	closed    bool
}

// OpenS3Volume uses the agent's pinned mTLS client for the authority.
// Object credentials never enter the control request or the VM.
func OpenS3Volume(ctx context.Context, c *client.Client, b VolumeBinding, dir string, cfg sbd.S3Config) (*VolumeSession, error) {
	if c == nil {
		return nil, sbd.ErrRange
	}
	return OpenVolume(ctx, c, b, dir, func(store sbd.ManifestStore) (sbd.ObjectBackend, error) {
		cfg.ManifestStore = store
		return sbd.NewS3Backend(cfg)
	})
}

// OpenVolume takes the lifetime context of the session. The factory must
// delegate all head operations to the supplied store.
func OpenVolume(ctx context.Context, c VolumeControl, b VolumeBinding, dir string, backend func(sbd.ManifestStore) (sbd.ObjectBackend, error)) (session *VolumeSession, err error) {
	if !protocol.ValidVolumeID(b.VolumeID) || !protocol.ValidID(b.NodeID) || !protocol.ValidID(b.SandboxID) || !protocol.ValidID(b.InstanceID) || b.NodeLeaseEpoch < 1 || b.WriterEpoch == 0 || dir == "" || backend == nil || c == nil {
		return nil, sbd.ErrRange
	}
	m := &remoteManifest{binding: b, control: c}
	objects, err := backend(m)
	if err != nil {
		return nil, err
	}
	if objects == nil {
		return nil, sbd.ErrRange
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
	m.fence = sbd.NewLeaseFence(b.WriterEpoch, time.Until(deadline))
	lifetime, cancel := context.WithCancel(ctx)
	s := &VolumeSession{authority: m, cancel: cancel, done: make(chan struct{}), closeIdle: closeIdle}
	go m.renew(lifetime, deadline, s.done)
	v, err := sbd.Open(ctx, sbd.Options{Backend: objects, Directory: dir, VolumeID: b.VolumeID, Size: m.size, WriterEpoch: b.WriterEpoch, Fence: m.fence})
	if err != nil {
		cancel()
		<-s.done
		return nil, err
	}
	s.Volume = v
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
		return sbd.ErrFenced
	}
	s.closed = true
	defer s.closeIdle()
	defer func() { s.cancel(); <-s.done }()
	root, err := s.Volume.SealAndClose(ctx)
	if err != nil {
		return err
	}
	q := s.authority.request()
	expected := encodedRoot(root)
	q.ExpectedRoot = &expected
	_, err = s.authority.call(ctx, "release", q)
	return err
}
