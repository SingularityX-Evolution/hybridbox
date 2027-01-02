package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Digest = [sha256.Size]byte

// DurabilityMode selects the acknowledgements required at a guest barrier.
// The zero value preserves local WAL behavior for existing callers.
type DurabilityMode string

const (
	LocalWAL      DurabilityMode = "local_wal"
	ReplicatedWAL DurabilityMode = "replicated_wal"
)

// Manifest is the authoritative, linearizable head for one volume.
type Manifest struct {
	ID                Digest
	Size, WriterEpoch uint64
	Root              Digest
	Recovery          RecoveryHead
	ReplicaID         Digest // nonzero pins a replicated volume to one durable receiver
}

func (m Manifest) Durability() DurabilityMode {
	if m.ReplicaID != (Digest{}) {
		return ReplicatedWAL
	}
	return LocalWAL
}

// Keep the original checksum and layout when no recovery log is active.
// An old reader rejects a longer active head instead of losing its suffix.
type manifestV1 struct {
	ID                Digest
	Size, WriterEpoch uint64
	Root              Digest
}

// Preserve the P1 layout too. A replicated head always uses the longer
// record, even with an empty recovery log, so older engines reject it.
type manifestV2 struct {
	Base     manifestV1
	Recovery RecoveryHead
}

func (m manifestV2) current() Manifest {
	h := m.Base.current()
	h.Recovery = m.Recovery
	return h
}

const maxHeadBytes = 4 << 10

func (m Manifest) base() manifestV1 { return manifestV1{m.ID, m.Size, m.WriterEpoch, m.Root} }

func (m manifestV1) current() Manifest {
	return Manifest{ID: m.ID, Size: m.Size, WriterEpoch: m.WriterEpoch, Root: m.Root}
}

func (m Manifest) record() []byte {
	if m.ReplicaID != (Digest{}) {
		return checkedRecord(m)
	}
	if m.Recovery.Count == 0 {
		return checkedRecord(m.base())
	}
	return checkedRecord(manifestV2{m.base(), m.Recovery})
}

func decodeManifest(raw []byte, m *Manifest) error {
	var legacy manifestV1
	var log manifestV2
	if len(raw) == binary.Size(legacy)+sha256.Size {
		if err := decodeRecord(raw, &legacy); err != nil {
			return err
		}
		*m = legacy.current()
	} else if len(raw) == binary.Size(log)+sha256.Size {
		if decodeRecord(raw, &log) != nil || log.Recovery.Count == 0 {
			return ErrCorrupt
		}
		*m = log.current()
	} else if decodeRecord(raw, m) != nil || m.ReplicaID == (Digest{}) {
		return ErrCorrupt
	}
	if !m.Recovery.Valid(m.WriterEpoch) {
		return ErrCorrupt
	}
	return nil
}

// ObjectBackend separates immutable blobs from a fenced control plane.
// Claim must create exclusively or advance the epoch strictly, retaining Root.
// CompareAndSwapManifest must check both predicates in the same transaction.
// GetRange returns owned bytes. No method may treat missing data as a hole.
type ObjectBackend interface {
	ManifestStore
	PutImmutable(context.Context, Digest, []byte) error
	GetRange(ctx context.Context, key Digest, offset, length int64) ([]byte, error)
	Head(context.Context, Digest) (int64, error)
}

// SizedRangeReader is an optional fast path for transports that return the
// object length in the same response as the requested bytes. Callers must
// check that length against the whole object or the pinned segment bounds.
type SizedRangeReader interface {
	GetRangeWithSize(ctx context.Context, key Digest, offset, length int64) ([]byte, int64, error)
}

// Generic ranges have no index or trusted total. Preserve the independent
// size check for callers that cannot validate a segment or whole object.
func checkedRange(ctx context.Context, b interface {
	SizedRangeReader
	Head(context.Context, Digest) (int64, error)
}, key Digest, off, n int64) ([]byte, error) {
	if off < 0 || n <= 0 || n > maxObject || off > maxObject-n {
		return nil, ErrRange
	}
	size, err := b.Head(ctx, key)
	if err != nil {
		return nil, err
	}
	if off+n > size {
		return nil, ErrCorrupt
	}
	data, total, err := b.GetRangeWithSize(ctx, key, off, n)
	if err != nil {
		return nil, err
	}
	if total != size {
		return nil, ErrCorrupt
	}
	return data, nil
}

// ManifestStore can move head transactions to an external authority while
// immutable blobs remain in object storage.
type ManifestStore interface {
	Current(ctx context.Context, volumeID string) (Manifest, error)
	Claim(ctx context.Context, volumeID string, size, writerEpoch uint64, create bool) (Manifest, error)
	CompareAndSwapManifest(ctx context.Context, volumeID string, writerEpoch uint64, expectedParentRoot, newRoot Digest) error
}

// ReplicaManifestStore checks the pinned receiver in the same transaction
// as writer admission. A legacy Claim cannot take over a replicated volume.
type ReplicaManifestStore interface {
	ClaimReplica(ctx context.Context, id string, size, epoch uint64, create bool, replicaID Digest) (Manifest, error)
}

func claimVolume(ctx context.Context, b ManifestStore, id string, size, epoch uint64, create bool, peer Digest) (Manifest, error) {
	if peer == (Digest{}) {
		return b.Claim(ctx, id, size, epoch, create)
	}
	switch t := b.(type) {
	case *TieredBackend:
		return claimVolume(ctx, t.ObjectBackend, id, size, epoch, create, peer)
	case *ProxyBackend:
		return claimVolume(ctx, t.ManifestStore, id, size, epoch, create, peer)
	case ReplicaManifestStore:
		return t.ClaimReplica(ctx, id, size, epoch, create, peer)
	}
	return Manifest{}, ErrConflict
}

var (
	ErrConflict = errors.New("bds: epoch or parent conflict")
	ErrCorrupt  = errors.New("bds: invalid or incomplete data")
)

var order = binary.BigEndian

func volumeKey(id string) Digest             { return sha256.Sum256([]byte(id)) }
func equalHash(data []byte, key Digest) bool { return sha256.Sum256(data) == key }

func checkedRecord(value any) []byte {
	var buf bytes.Buffer
	if err := binary.Write(&buf, order, value); err != nil {
		panic(err)
	} // fixed-size internal records
	sum := sha256.Sum256(buf.Bytes())
	return append(buf.Bytes(), sum[:]...)
}

func decodeRecord(data []byte, to any) error {
	n := binary.Size(to)
	if len(data) != n+sha256.Size || !equalHash(data[:n], Digest(data[n:])) {
		return ErrCorrupt
	}
	return binary.Read(bytes.NewReader(data[:n]), order, to)
}

// replace persists the contents before the name. Failure after rename has an
// uncertain outcome, so a caller must never undo it by deleting the new file.
// A fence rejection from check always leaves the previous name intact.
func replace(dir, name string, data []byte, check func() error) error {
	return (fileDir{path: dir}).replace(name, data, check)
}

func (d fileDir) replace(name string, data []byte, check func() error) error {
	f, err := d.temp(".pending-")
	if err != nil {
		return err
	}
	defer d.remove(filepath.Base(f.Name()))
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if check != nil {
		if err = check(); err != nil {
			return err
		}
	}
	if err = d.rename(f, name); err != nil {
		return err
	}
	return d.sync()
}

func syncDir(dir string) error {
	return (fileDir{path: dir}).sync()
}

// Faults are optional test hooks. Hooks run outside backend locks.
type Faults struct {
	Range     func(key Digest, offset int64, data []byte) ([]byte, error)
	BeforeCAS func() error
}

// ReferenceBackend implements both a volatile test store and a directory store
// shared by cooperating processes on one local filesystem. Both use the same
// compare-and-swap path. The directory must be dedicated to this backend.
type ReferenceBackend struct {
	mu      sync.Mutex
	dir     string
	root    *os.Root
	files   map[string][]byte
	updated map[string]time.Time
	faults  Faults
}

func (b *ReferenceBackend) directory() fileDir { return fileDir{b.dir, b.root} }

func NewMemoryBackend() *ReferenceBackend {
	return &ReferenceBackend{files: make(map[string][]byte), updated: make(map[string]time.Time)}
}

func NewDirectoryBackend(dir string) (*ReferenceBackend, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &ReferenceBackend{dir: dir}, nil
}

func (b *ReferenceBackend) SetFaults(f Faults) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.faults = f
}

func (b *ReferenceBackend) transaction(ctx context.Context, fn func() error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dir != "" && b.root == nil {
		lock, err := lockDirectory(b.dir, false)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	if err := checkGuard(ctx); err != nil {
		return err
	}
	return fn()
}

func (b *ReferenceBackend) read(name string, limit int64) ([]byte, error) {
	if b.dir == "" {
		p, ok := b.files[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		if int64(len(p)) > limit {
			return nil, ErrCorrupt
		}
		return p, nil
	}
	f, err := b.directory().open(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(p)) > limit {
		return nil, ErrCorrupt
	}
	return p, err
}

func (b *ReferenceBackend) write(ctx context.Context, name string, data []byte) error {
	if b.dir != "" {
		return b.directory().replace(name, data, func() error { return checkGuard(ctx) })
	}
	b.files[name] = bytes.Clone(data)
	b.updated[name] = time.Now()
	return nil
}

func objectName(key Digest) string { return hex.EncodeToString(key[:]) }
func headName(id string) string    { return "head-" + objectName(volumeKey(id)) }

func (b *ReferenceBackend) PutImmutable(ctx context.Context, key Digest, data []byte) error {
	if len(data) > maxObject || !equalHash(data, key) {
		return ErrCorrupt
	}
	return b.transaction(ctx, func() error {
		name := objectName(key)
		prev, err := b.read(name, maxObject)
		if errors.Is(err, os.ErrNotExist) {
			return b.write(ctx, name, data)
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(data, prev) {
			return ErrCorrupt
		}
		return nil
	})
}

func (b *ReferenceBackend) Head(ctx context.Context, key Digest) (n int64, err error) {
	err = b.transaction(ctx, func() error {
		name := objectName(key)
		if b.dir == "" {
			p, ok := b.files[name]
			if !ok {
				return os.ErrNotExist
			}
			n = int64(len(p))
		} else {
			info, e := b.directory().stat(name)
			if e != nil {
				return e
			}
			n = info.Size()
		}
		return nil
	})
	return
}

func (b *ReferenceBackend) GetRange(ctx context.Context, key Digest, off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || n > maxObject || off > maxObject-n {
		return nil, ErrRange
	}
	var data []byte
	var faults Faults
	err := b.transaction(ctx, func() error {
		faults = b.faults
		name := objectName(key)
		if b.dir == "" {
			p, ok := b.files[name]
			if !ok {
				return os.ErrNotExist
			}
			if off+n > int64(len(p)) {
				return io.ErrUnexpectedEOF
			}
			data = bytes.Clone(p[off : off+n])
			return nil
		}
		f, e := b.directory().open(name, os.O_RDONLY)
		if e != nil {
			return e
		}
		defer f.Close()
		data = make([]byte, n)
		_, e = f.ReadAt(data, off)
		return e
	})
	if err != nil {
		return nil, err
	}
	if faults.Range != nil {
		return faults.Range(key, off, data)
	}
	return data, nil
}

// Ephemeral heads name deltas, not standalone remote roots. A regular
// directory backend must never mistake a private checkpoint for a full index.
func (b *ReferenceBackend) manifestName(id string) string {
	if b.root != nil {
		return "local-" + headName(id)
	}
	return headName(id)
}

func (b *ReferenceBackend) current(id string) (Manifest, error) {
	var m Manifest
	raw, err := b.read(b.manifestName(id), maxHeadBytes)
	if err != nil {
		return m, err
	}
	if err = decodeManifest(raw, &m); err != nil || m.ID != volumeKey(id) || m.WriterEpoch == 0 {
		return m, ErrCorrupt
	}
	return m, nil
}

func (b *ReferenceBackend) Current(ctx context.Context, id string) (m Manifest, err error) {
	err = b.transaction(ctx, func() error {
		var e error
		m, e = b.current(id)
		return e
	})
	return
}

func (b *ReferenceBackend) Claim(ctx context.Context, id string, size, epoch uint64, create bool) (Manifest, error) {
	return b.claim(ctx, id, size, epoch, create, Digest{})
}

func (b *ReferenceBackend) ClaimReplica(ctx context.Context, id string, size, epoch uint64, create bool, peer Digest) (Manifest, error) {
	if peer == (Digest{}) {
		return Manifest{}, ErrRange
	}
	return b.claim(ctx, id, size, epoch, create, peer)
}

func (b *ReferenceBackend) claim(ctx context.Context, id string, size, epoch uint64, create bool, peer Digest) (m Manifest, err error) {
	err = b.transaction(ctx, func() error {
		if id == "" || epoch == 0 || size == 0 || size%PageSize != 0 {
			return ErrRange
		}
		prev, e := b.current(id)
		if create {
			if e == nil {
				return ErrConflict
			}
			if !errors.Is(e, os.ErrNotExist) {
				return e
			}
		} else {
			if e != nil {
				return e
			}
			if prev.Size != size || epoch <= prev.WriterEpoch || prev.ReplicaID != peer {
				return ErrConflict
			}
		}
		m = Manifest{ID: volumeKey(id), Size: size, WriterEpoch: epoch, Root: prev.Root, Recovery: prev.Recovery, ReplicaID: peer}
		if err := checkGuard(ctx); err != nil {
			return err
		}
		return b.write(ctx, b.manifestName(id), m.record())
	})
	return
}

func (b *ReferenceBackend) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root Digest) error {
	return b.CompareAndSwapHead(ctx, id, Manifest{ID: volumeKey(id), WriterEpoch: epoch, Root: parent}, root, RecoveryHead{})
}

func (b *ReferenceBackend) CompareAndSwapHead(ctx context.Context, id string, before Manifest, root Digest, next RecoveryHead) error {
	b.mu.Lock()
	hook := b.faults.BeforeCAS
	b.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return err
		}
	}
	return b.transaction(ctx, func() error {
		m, err := b.current(id)
		if err != nil {
			return err
		}
		if !matchesHead(m, before) {
			return ErrConflict
		}
		if next != (RecoveryHead{}) {
			if root != m.Root {
				return ErrConflict
			}
			read := func(k Digest, n int64) ([]byte, error) { return b.read(objectName(k), n) }
			if err := verifyAppend(ctx, read, m, next); err != nil {
				return err
			}
			if err := checkGuard(ctx); err != nil {
				return err
			}
			m.Recovery = next
			return b.write(ctx, b.manifestName(id), m.record())
		}
		raw, err := b.read(objectName(root), maxObject)
		if err != nil {
			return err
		}
		m.Root, m.Recovery = root, RecoveryHead{}
		idx, err := decodeIndex(m, raw)
		if err != nil || checkChild(before, idx.Header) != nil {
			return fmt.Errorf("%w: invalid child root", ErrCorrupt)
		}
		// Sweep may have run between verification and this transaction.
		seen := make(map[Digest]bool)
		for _, e := range idx.Pages {
			if e.Segment == (Digest{}) || seen[e.Segment] {
				continue
			}
			seen[e.Segment] = true
			raw, err := b.read(objectName(e.Segment), segmentHeader+pagesPerSegment*PageSize)
			if err != nil {
				return err
			}
			if !equalHash(raw, e.Segment) {
				return ErrCorrupt
			}
		}
		if err := checkGuard(ctx); err != nil {
			return err
		}
		return b.write(ctx, b.manifestName(id), m.record())
	})
}
