package bds

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Ephemeral is a fresh, single-writer device. It deliberately has no remote
// backend, resume, upload or hibernation API. The caller owns disk removal.
type Ephemeral struct {
	v     *Volume
	close func() error
}

// OpenEphemeral accepts a pinned private disk directory. Both subdirectories
// must be new. A failed attempt is retained for the owning runtime to inspect.
func OpenEphemeral(ctx context.Context, disk *os.Root, id string, size uint64) (*Ephemeral, error) {
	if disk == nil || id == "" || size == 0 || size%PageSize != 0 {
		return nil, ErrRange
	}
	if err := disk.Mkdir("wal", 0700); err != nil {
		return nil, err
	}
	if err := disk.Mkdir("objects", 0700); err != nil {
		return nil, err
	}
	log, err := openPrivateDir(disk, "wal")
	if err != nil {
		return nil, err
	}
	objects, err := openPrivateDir(disk, "objects")
	if err != nil {
		log.Close()
		return nil, err
	}
	// The local writer belongs to this one launch. A control lease renewal
	// must not rotate its NBD session while the guest has ext4 mounted.
	fence := NewLeaseFence(1, math.MaxInt64)
	store := &ReferenceBackend{dir: objects.Name(), root: objects}
	v, err := openVolume(ctx, Options{
		Directory: log.Name(), Backend: store, VolumeID: id, Size: size,
		Fence: fence, WriterEpoch: 1, Create: true, AutoSeal: true, DisableInline: true,
		MicroSegmentInterval: new(time.Duration),
	}, log)
	if err != nil {
		fence.Revoke()
		return nil, errors.Join(err, log.Close(), objects.Close())
	}
	v.ephemeral = &localCheckpoints{objects: objects, refs: make(map[Digest]int)}
	return &Ephemeral{v: v, close: sync.OnceValue(func() error {
		fence.Revoke()
		// Close interrupts and joins NBD connections without a final Seal.
		// A cancelled read may still have a shared read-ahead in progress.
		err := v.Close()
		return errors.Join(err, log.Close(), objects.Close())
	})}, nil
}

func (e *Ephemeral) ListenNBD(ctx context.Context) (*Listener, error) { return e.v.ListenNBD(ctx) }
func (e *Ephemeral) Size() uint64                                     { return e.v.opts.Size }
func (e *Ephemeral) CanInitialize() bool                              { return true }
func (e *Ephemeral) Close() error                                     { return e.close() }

func openPrivateDir(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrConflict
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, ErrConflict
	}
	return root, nil
}

// Keep existing directory stores path-based. A local temporary volume
// supplies open roots so even a renamed directory cannot redirect its I/O.
type fileDir struct {
	path string
	root *os.Root
}

func (d fileDir) open(name string, flags int) (*os.File, error) {
	if d.root != nil {
		return d.root.OpenFile(name, flags, 0)
	}
	return os.OpenFile(filepath.Join(d.path, name), flags, 0)
}
func (d fileDir) stat(name string) (fs.FileInfo, error) {
	if d.root != nil {
		return d.root.Stat(name)
	}
	return os.Stat(filepath.Join(d.path, name))
}
func (d fileDir) temp(prefix string) (*os.File, error) {
	if d.root != nil {
		return d.root.OpenFile(prefix+rand.Text(), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	}
	return os.CreateTemp(d.path, prefix)
}
func (d fileDir) rename(f *os.File, name string) error {
	if d.root != nil {
		return d.root.Rename(filepath.Base(f.Name()), name)
	}
	return os.Rename(f.Name(), filepath.Join(d.path, name))
}
func (d fileDir) remove(name string) error {
	if d.root != nil {
		return d.root.Remove(name)
	}
	return os.Remove(filepath.Join(d.path, name))
}
func (d fileDir) sync() error {
	f, err := d.open(".", os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// A temporary device has no reopen path. Each seal writes a verified delta,
// while the in-memory index retains the live mapping across all checkpoints.
// Repeated overwrites must not accumulate every previous object until release.
type localCheckpoints struct {
	objects *os.Root
	// refs counts mapped pages and in-flight reads. Updates use either
	// Volume.mu exclusively, or Volume.mu shared followed by cache.mu.
	refs    map[Digest]int
	fetches sync.WaitGroup
}

// installDelta runs with Volume.mu held exclusively after the WAL checkpoint.
// A read crossing an overwrite pins its original segment until finishFlight.
func (v *Volume) installDelta(next *index) {
	local := v.ephemeral
	refs := local.refs
	if v.root != (Digest{}) {
		refs[v.root] = 0 // The previous delta is never replayed.
	}
	for p, e := range next.Pages {
		if old := v.index.Pages[p]; old.Slot != 0 {
			refs[old.Segment]--
		}
		if e.Slot != 0 {
			refs[e.Segment]++
			v.index.Pages[p] = e
		} else {
			delete(v.index.Pages, p)
			if _, dirty := v.dirty[p]; !dirty {
				v.coverage--
			}
		}
	}
	if v.index.segments == nil {
		v.index.segments = make(map[Digest]*segmentBounds)
	}
	maps.Copy(v.index.segments, next.segments)
	next.Pages, next.segments = v.index.Pages, v.index.segments
	for key, n := range refs {
		if n != 0 {
			continue
		}
		// Retry an unlink failure at the next checkpoint. Teardown still
		// checks the entire directory and never certifies a partial removal.
		if err := local.objects.Remove(objectName(key)); err == nil || errors.Is(err, os.ErrNotExist) {
			delete(refs, key)
			delete(next.segments, key)
		}
	}
}
