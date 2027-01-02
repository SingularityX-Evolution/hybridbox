package upgrader

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var ErrLocked = errors.New("upgrade lock unavailable")
var errUnsafe = errors.New("unsafe upgrade directory or file")

// StateStore pins one private, locally provisioned installation. All names
// within it are fixed by this package. Never use a release asset as a path.
type StateStore struct {
	// AgentGuard owns the runtime lock for the full Darwin agent move.
	AgentGuard func(func() error) error
	dir        string
	platformDir
}

func Open(dir string) (*StateStore, error) {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || runtime.GOOS == "linux" && (dir == "/opt/hybridbox" || strings.HasPrefix(dir, "/opt/hybridbox/")) {
		return nil, errUnsafe
	}
	p, e := openDirectory(dir)
	if e != nil {
		return nil, e
	}
	return &StateStore{dir: dir, platformDir: p}, nil
}
func (s *StateStore) Path() string       { return filepath.Join(s.dir, live) }
func (s *StateStore) StagedPath() string { return s.Path() + ".new" }

func (s *StateStore) file(name string, flag int) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/:\x00") {
		return nil, errUnsafe
	}
	return s.openFile(name, flag)
}
func (s *StateStore) read(name string) ([]byte, error) {
	f, e := s.file(name, os.O_RDONLY)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxMetadata+1))
	if len(b) > maxMetadata {
		return nil, errMetadata
	}
	return b, e
}
func (s *StateStore) atomic(name string, b []byte) error {
	if len(b) > maxMetadata {
		return errMetadata
	}
	tmp := ".write-" + rand.Text()
	f, e := s.file(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return e
	}
	defer s.remove(tmp)
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return s.move(tmp, name, true)
}

// The OS releases the advisory lock even on an unclean exit. A separate
// lifetime lock prevents two daemon supervisors from owning the same slot.
func (s *StateStore) lock(name string) (*os.File, error) {
	f, e := s.file(name, os.O_RDWR|os.O_CREATE)
	if e != nil {
		return nil, e
	}
	if e = tryLock(f); e != nil {
		f.Close()
		if lockBusy(e) {
			return nil, ErrLocked
		}
		return nil, e
	}
	return f, nil
}
func (s *StateStore) Lock() (*os.File, error)      { return s.lock("transaction.lock") }
func (s *StateStore) Supervise() (*os.File, error) { return s.lock("supervisor.lock") }

type image struct{ Digest, ID string }

func (s *StateStore) inspect(name string) (image, error) {
	f, e := s.file(name, os.O_RDONLY)
	if errors.Is(e, os.ErrNotExist) {
		return image{}, nil
	}
	if e != nil {
		return image{}, e
	}
	defer f.Close()
	id, e := fileID(f)
	if e != nil {
		return image{}, e
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxImage+1))
	if e != nil || n == 0 || n > maxImage {
		return image{}, errUnsafe
	}
	return image{hex.EncodeToString(h.Sum(nil)), id}, nil
}
func (s *StateStore) Digest() (string, error) {
	im, e := s.inspect(live)
	if e != nil || im.Digest == "" {
		return "", errUnsafe
	}
	return im.Digest, nil
}
func (s *StateStore) check(name, digest string) error {
	im, e := s.inspect(name)
	if e != nil || im.Digest != digest || !isDigest(digest) {
		return errUnsafe
	}
	return nil
}
func (s *StateStore) discard(name string) error {
	f, e := s.file(name, os.O_RDONLY)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	f.Close()
	return s.remove(name)
}
