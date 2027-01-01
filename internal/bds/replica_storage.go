package bds

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
)

const (
	replicaChunk      = 4 << 20
	replicaHeadMagic  = "BDSREP01"
	replicaStoreMagic = "BDSRCP01"
)

// ReplicaServer owns a private directory for its entire lifetime. A hashed
// lock table bounds the number of locks even with many historical volumes.
type ReplicaServer struct {
	life     sync.RWMutex
	locks    [64]sync.Mutex
	slots    chan struct{}
	dir      *os.File
	root     *os.Root
	id       Digest
	token    string
	maxBytes int64
}

// ReplicaServerOptions bounds retained, untrimmed bytes per volume.
// One partially retired chunk can remain below the logical start.
type ReplicaServerOptions struct {
	Directory string
	Token     string `json:"-"`
	MaxBytes  int64
}

type replicaIdentity struct {
	Magic [8]byte
	ID    Digest
}

// The head is the durable acknowledgement witness. Offsets identify a
// half-open interval in the epoch's sequential stream. Base is the hash
// after translating any recovery log to this epoch. Origin is its hash in
// object storage. They are identical until a cross-epoch recovery.
type replicaHead struct {
	Magic       [8]byte
	Store, ID   Digest
	Size, Epoch uint64
	Base, Tip   replicaPoint
	Origin      Digest
	Start, End  int64
}

func (h replicaHead) valid() bool {
	return string(h.Magic[:]) == replicaHeadMagic && h.Epoch != 0 && h.Base.valid() && h.Tip.valid() &&
		(h.Origin == (Digest{})) == (h.Base.Seq == 0) && h.Start >= 0 && h.End >= h.Start && h.Tip.Seq >= h.Base.Seq &&
		(h.Base.Seq != h.Tip.Seq || h.Base == h.Tip) && (h.Start == h.End) == (h.Base == h.Tip)
}

func OpenReplicaServer(o ReplicaServerOptions) (*ReplicaServer, error) {
	if o.Directory == "" || !validReplicaToken(o.Token) || o.MaxBytes < 0 {
		return nil, ErrRange
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 512 << 20
	}
	dir, err := privateCacheDir(o.Directory)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir.Name())
	if err != nil {
		dir.Close()
		return nil, err
	}
	s := &ReplicaServer{dir: dir, root: root, slots: make(chan struct{}, 4), token: o.Token, maxBytes: o.MaxBytes}
	owner, e := dir.Stat()
	opened, err := root.Stat(".")
	if e != nil || err != nil || !os.SameFile(owner, opened) || opened.Mode().Perm() != 0700 {
		s.Close()
		return nil, ErrRange
	}
	var identity replicaIdentity
	err = readReplicaRecord(root, "identity", &identity)
	if errors.Is(err, os.ErrNotExist) {
		// Never invent a new identity for a populated store.
		if _, e := dir.Readdirnames(1); e != io.EOF {
			s.Close()
			return nil, ErrCorrupt
		}
		identity.Magic = [8]byte([]byte(replicaStoreMagic))
		rand.Read(identity.ID[:])
		err = writeReplicaRecord(root, "identity", identity)
	}
	if err != nil || identity.ID == (Digest{}) || string(identity.Magic[:]) != replicaStoreMagic {
		s.Close()
		return nil, errors.Join(ErrCorrupt, err)
	}
	s.id = identity.ID
	return s, nil
}

func (s *ReplicaServer) Close() error {
	s.life.Lock()
	defer s.life.Unlock()
	if s.root == nil {
		return nil
	}
	err := errors.Join(s.root.Close(), s.dir.Close())
	s.root = nil
	return err
}

func syncReplicaDir(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Check the named inode before and after opening it. Only canonical files
// created by this receiver are eligible for reads, truncation or append.
func replicaFile(root *os.Root, name string, flags int) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, ErrCorrupt
	}
	f, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0600 {
		f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}

func readReplicaRecord(root *os.Root, name string, value any) error {
	f, err := replicaFile(root, name, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(binary.Size(value)+sha256.Size+1)))
	if err != nil {
		return err
	}
	return decodeRecord(data, value)
}

func writeReplicaRecord(root *os.Root, name string, value any) error {
	tmp := ".pending-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = f.Write(checkedRecord(value))
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = root.Rename(tmp, name); err != nil {
		return err
	}
	return syncReplicaDir(root)
}

// All file names under a volume root are derived from integers. A chunk
// boundary may fall inside a frame. Trimming unlinks only whole covered
// chunks, without rewriting live records or compacting the stream.
type replicaStream struct {
	root  *os.Root
	epoch uint64
}

func (s replicaStream) name(index int64) string {
	return fmt.Sprintf("%016x-%016x.wal", s.epoch, index)
}

func (s replicaStream) ReadAt(dst []byte, offset int64) (int, error) {
	total := 0
	for len(dst) > 0 {
		f, err := replicaFile(s.root, s.name(offset/replicaChunk), os.O_RDONLY)
		if err != nil {
			return total, err
		}
		within := offset % replicaChunk
		n, err := f.ReadAt(dst[:min(int64(len(dst)), replicaChunk-within)], within)
		total += n
		if err = errors.Join(err, f.Close()); err != nil {
			return total, err
		}
		offset += int64(n)
		dst = dst[n:]
	}
	return total, nil
}

func (s replicaStream) reader(end int64) *replicaReader {
	return &replicaReader{end: end, window: 256 << 10, load: func(off, n int64) ([]byte, error) {
		dst := make([]byte, n)
		_, err := s.ReadAt(dst, off)
		return dst, err
	}}
}

// Write and sync only bytes beyond the committed witness. A failed or
// interrupted append may have left unacknowledged bytes after that offset.
func (s replicaStream) appendAt(data []byte, offset int64) error {
	for len(data) > 0 {
		name := s.name(offset / replicaChunk)
		within := offset % replicaChunk
		f, err := replicaFile(s.root, name, os.O_RDWR)
		if errors.Is(err, os.ErrNotExist) && within == 0 {
			f, err = s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		}
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err == nil && info.Size() < within {
			err = ErrCorrupt
		}
		if err == nil && info.Size() > within {
			err = f.Truncate(within)
		}
		n := min(int64(len(data)), replicaChunk-within)
		if err == nil {
			_, err = f.WriteAt(data[:n], within)
		}
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		data = data[n:]
		offset += n
	}
	// Persist new chunk names before the witness can refer to them.
	return syncReplicaDir(s.root)
}

// Successful admission is also a safe retry point for retirement interrupted
// after the head rename. Never follow links or remove unrelated names.
func (s replicaStream) reclaim(h replicaHead) error {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "head" {
			continue
		}
		var epoch uint64
		var index int64
		n, e := fmt.Sscanf(name, "%016x-%016x.wal", &epoch, &index)
		if n == 2 && e == nil && index >= 0 && (replicaStream{s.root, epoch}).name(index) == name {
			if epoch == h.Epoch && index >= h.Start/replicaChunk && h.End > h.Start && index <= (h.End-1)/replicaChunk {
				if !entry.Type().IsRegular() {
					return ErrCorrupt
				}
				continue
			}
		} else if !strings.HasPrefix(name, ".pending-") {
			return ErrCorrupt
		}
		if !entry.Type().IsRegular() {
			return ErrCorrupt
		}
		if err = s.root.Remove(name); err != nil {
			return err
		}
	}
	return syncReplicaDir(s.root)
}

func (s *ReplicaServer) volumeRoot(id Digest, init bool) (*os.Root, bool, error) {
	name := objectName(id)
	created := false
	if init {
		err := s.root.Mkdir(name, 0700)
		created = err == nil
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
		if err := syncReplicaDir(s.root); err != nil {
			return nil, false, err
		}
	}
	info, err := s.root.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, false, ErrCorrupt
	}
	root, err := s.root.OpenRoot(name)
	if err != nil {
		return nil, false, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0700 {
		root.Close()
		return nil, false, ErrCorrupt
	}
	return root, created, nil
}
