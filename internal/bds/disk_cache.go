package bds

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// DiskCacheOptions describes a private, disposable directory on local media.
// MaxBytes bounds the sum of encoded object lengths, including staged writes.
type DiskCacheOptions struct {
	Directory      string `json:"directory"`
	MaxBytes       int64  `json:"max_bytes"`
	MaxObjectBytes int64  `json:"max_object_bytes,omitempty"`
}

// DiskCache is shared by volumes and transports, never by competing eviction
// ledgers. One process owns the directory lock until Close. No network call
// is made under mu. A nil cache is the disabled configuration.
type DiskCache struct {
	mu                        sync.Mutex
	dir                       *os.File
	identity                  os.FileInfo // immutable for the lifetime of this ledger
	root                      *os.Root
	maxBytes, maxObject, used int64
	lru                       list.List
	items                     map[string]*list.Element
	filling                   map[string]chan struct{}
}

type diskEntry struct {
	name string
	size int64
	// These hashes are derived only from a verified whole object. They
	// protect partial ReadAt hits even if the file's mtime is forged.
	blocks []Digest
}

const (
	cachePrefix = "bds-cache-"
	cacheTemp   = ".bds-cache-"
)

// Refuse aliases, including links in parent directories. macOS exposes
// /tmp and /var as system aliases into /private.
func privateCacheDir(path string) (*os.File, error) {
	dir, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for p := dir; p != filepath.Dir(p); p = filepath.Dir(p) {
		if runtime.GOOS == "darwin" && (p == "/tmp" || p == "/var") && p != dir {
			continue
		}
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() || (p == dir && info.Mode().Perm() != 0700) {
			return nil, ErrRange
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return lockDirectory(dir, true)
}

func OpenDiskCache(o DiskCacheOptions) (*DiskCache, error) {
	if o.Directory == "" || o.MaxBytes <= 0 {
		return nil, nil
	}
	if o.MaxObjectBytes == 0 {
		o.MaxObjectBytes = 8 << 20
	}
	if o.MaxObjectBytes < 0 {
		return nil, ErrRange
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
	c := &DiskCache{dir: dir, root: root, maxBytes: o.MaxBytes, maxObject: min(o.MaxBytes, o.MaxObjectBytes, maxObject),
		items: make(map[string]*list.Element), filling: make(map[string]chan struct{})}
	if err := c.scan(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *DiskCache) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root == nil {
		return nil
	}
	err := errors.Join(c.root.Close(), c.dir.Close())
	c.root, c.dir, c.items = nil, nil, nil
	c.lru.Init()
	c.used = 0
	return err
}

func cacheDigest(name string) (Digest, bool) {
	tail, ok := strings.CutPrefix(name, cachePrefix)
	if !ok {
		return Digest{}, false
	}
	if scope, key, scoped := strings.Cut(tail, "-"); scoped {
		if _, ok := parseDigest(scope); !ok {
			return Digest{}, false
		}
		tail = key
	}
	return parseDigest(tail)
}

func (c *DiskCache) scan() error {
	owner, err := c.dir.Stat()
	if err != nil {
		return err
	}
	info, err := c.root.Stat(".")
	if err != nil || !os.SameFile(owner, info) || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrRange
	}
	c.identity = owner
	files, err := c.dir.Readdir(-1)
	if err != nil {
		return err
	}
	// Check ownership of the entire directory before cleaning even one file.
	for _, f := range files {
		_, ok := cacheDigest(f.Name())
		if !f.Mode().IsRegular() || (!ok && !strings.HasPrefix(f.Name(), cacheTemp)) {
			return ErrCorrupt
		}
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, f := range files {
		name := f.Name()
		key, ok := cacheDigest(name)
		if ok && f.Size() > 0 && f.Size() <= c.maxObject && f.Mode().Perm() == 0600 {
			data, err := c.readFile(name, f.Size(), 0, f.Size())
			if err == nil && equalHash(data, key) {
				if !c.reserve(f.Size()) {
					return ErrFull
				}
				c.add(name, data)
				continue
			}
		}
		if err := c.root.Remove(name); err != nil {
			return err
		}
	}
	return nil
}

func (c *DiskCache) add(name string, data []byte) {
	e := &diskEntry{name: name, size: int64(len(data)), blocks: make([]Digest, 0, (len(data)+PageSize-1)/PageSize)}
	for len(data) != 0 {
		n := min(len(data), PageSize)
		e.blocks = append(e.blocks, sha256.Sum256(data[:n]))
		data = data[n:]
	}
	c.items[name] = c.lru.PushFront(e)
	c.used += e.size
}

func (c *DiskCache) drop(el *list.Element) bool {
	e := el.Value.(*diskEntry)
	if err := c.root.Remove(e.name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	c.used -= e.size
	delete(c.items, e.name)
	c.lru.Remove(el)
	return true
}

func (c *DiskCache) reserve(n int64) bool {
	for c.used > c.maxBytes-n {
		if !c.drop(c.lru.Back()) {
			return false
		}
	}
	return true
}

func (c *DiskCache) readFile(name string, size, off, n int64) ([]byte, error) {
	before, err := c.root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() != size || before.Mode().Perm() != 0600 {
		return nil, ErrCorrupt
	}
	f, err := c.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(before, current) || current.Size() != size {
		return nil, ErrCorrupt
	}
	data := make([]byte, n)
	if got, err := f.ReadAt(data, off); err != nil || int64(got) != n {
		return nil, ErrCorrupt
	}
	return data, nil
}

// A length of zero requests a full object. Read just the covering checksum
// blocks for a range, returning an owned slice bounded to the requested bytes.
func (c *DiskCache) readLocked(name string, key Digest, off, n int64) ([]byte, int64) {
	el := c.items[name]
	if el == nil {
		return nil, 0
	}
	e := el.Value.(*diskEntry)
	if n == 0 {
		n = e.size
	}
	if off+n > e.size {
		return nil, 0
	}
	start := off / PageSize * PageSize
	end := min((off+n+PageSize-1)/PageSize*PageSize, e.size)
	data, err := c.readFile(name, e.size, start, end-start)
	if err == nil {
		if start == 0 && end == e.size {
			if !equalHash(data, key) {
				err = ErrCorrupt
			}
		} else {
			for p := start; p < end; p += PageSize {
				if !equalHash(data[p-start:min(p+PageSize, end)-start], e.blocks[p/PageSize]) {
					err = ErrCorrupt
					break
				}
			}
		}
	}
	if err != nil {
		c.drop(el)
		return nil, 0
	}
	c.lru.MoveToFront(el)
	now := time.Now()
	_ = c.root.Chtimes(name, now, now)
	return data[off-start : off+n-start : off+n-start], e.size
}

// save receives only whole, digest-verified objects. Cache errors can cost
// another fetch but cannot change the outcome of the authoritative operation.
func (c *DiskCache) save(name string, key Digest, data []byte) {
	n := int64(len(data))
	if n <= 0 || n > c.maxObject {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root == nil {
		return
	}
	if old := c.items[name]; old != nil {
		// Immutable hits already have a copy. Do not stage a second copy
		// or evict unrelated items during a publication readback.
		c.lru.MoveToFront(old)
		return
	}
	if _, err := c.root.Lstat(name); !errors.Is(err, os.ErrNotExist) || !c.reserve(n) {
		return
	}
	tmp := cacheTemp + rand.Text()
	f, err := c.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return
	}
	defer c.root.Remove(tmp)
	defer f.Close()
	if wrote, err := f.Write(data); err != nil || wrote != len(data) || f.Sync() != nil {
		return
	}
	// Reject a short or damaged local write before making its name visible.
	hash := sha256.New()
	if got, err := io.Copy(hash, io.NewSectionReader(f, 0, n)); err != nil || got != n || Digest(hash.Sum(nil)) != key {
		return
	}
	if c.root.Rename(tmp, name) != nil {
		return
	}
	c.add(name, data)
	_ = c.dir.Sync()
}
