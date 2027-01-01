package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCache(t *testing.T, dir string, maxBytes int64) *DiskCache {
	t.Helper()
	c, err := OpenDiskCache(DiskCacheOptions{Directory: dir, MaxBytes: maxBytes})
	must(t, err)
	t.Cleanup(func() { must(t, c.Close()) })
	return c
}

func TestTieredSharedVolume(t *testing.T) {
	ctx := t.Context()
	upstream := &objectMeter{ObjectBackend: NewMemoryBackend()}
	dir := filepath.Join(t.TempDir(), "cache")
	cache := testCache(t, dir, 4<<20)
	o := options(t, upstream, 1)
	o.DiskCache = cache
	o.Size = 64 * PageSize
	v := mount(t, o)
	data := pagePattern(64)
	must(t, v.Write(ctx, 0, data, true))
	seal(t, v)
	must(t, v.Close())
	// A cold mount using the shared cache gets both root and segment locally.
	for epoch, expected := range []int32{0, 2, 0, 0} {
		switch epoch {
		case 1:
			must(t, cache.Close())
			dir = filepath.Join(t.TempDir(), "empty")
			cache = testCache(t, dir, 4<<20)
		case 3:
			must(t, cache.Close())
			cache = testCache(t, dir, 4<<20)
		}
		upstream.gets.Store(0)
		upstream.heads.Store(0)
		o.DiskCache, o.Directory, o.Create, o.WriterEpoch = cache, t.TempDir(), false, uint64(epoch+2)
		cold := mount(t, o)
		checkData(t, cold, data)
		must(t, cold.Close())
		t.Logf("epoch %d: %d origin GET, %d HEAD including root", o.WriterEpoch, upstream.gets.Load(), upstream.heads.Load())
		if upstream.gets.Load() != expected || upstream.heads.Load() != expected {
			t.Fatal("unexpected upstream traffic")
		}
	}
}

func TestTieredSelfHeal(t *testing.T) {
	for _, fault := range []string{"flip", "truncate", "lost", "both"} {
		t.Run(fault, func(t *testing.T) {
			store := NewMemoryBackend()
			upstream := &objectMeter{ObjectBackend: store}
			dir := filepath.Join(t.TempDir(), "cache")
			cache := testCache(t, dir, 2<<20)
			o := options(t, upstream, 1)
			o.DiskCache = cache
			o.ReadAheadBytes = new(int)
			v := mount(t, o)
			data := pagePattern(16)
			must(t, v.Write(t.Context(), 0, data, true))
			seal(t, v)
			key := v.index.Pages[1].Segment
			path := filepath.Join(dir, cachePrefix+objectName(key))
			raw := readFile(t, path)
			bad := bytes.Clone(raw)
			bad[segmentHeader+PageSize+10] ^= 1
			switch fault {
			case "flip", "both":
				must(t, os.WriteFile(path, bad, 0600))
			case "truncate":
				must(t, os.Truncate(path, 17))
			case "lost":
				must(t, os.Remove(path))
			}
			upstream.gets.Store(0)
			if fault == "both" {
				store.mu.Lock()
				store.files[objectName(key)] = bad
				store.mu.Unlock()
				p := connect(t, v)
				p.command(cmdRead, 0, PageSize, PageSize, nil, nbdEIO)
				p.disconnect()
				if upstream.gets.Load() != 3 {
					t.Fatal("nested origin retries", upstream.gets.Load())
				}
				if !v.Quarantined() || v.cache.clean.byPage[1] != nil {
					t.Fatal("damaged data cached")
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("damaged copy retained", err)
				}
				return
			}
			got := make([]byte, PageSize)
			must(t, v.Read(t.Context(), PageSize, got))
			if !bytes.Equal(got, data[PageSize:2*PageSize]) || !bytes.Equal(raw, readFile(t, path)) || upstream.gets.Load() != 1 {
				t.Fatal("cache was not healed by one fetch", upstream.gets.Load())
			}
		})
	}
}

func TestTieredIntegrityAndScope(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "cache")
	c := testCache(t, dir, 1<<20)
	upstream := &objectMeter{ObjectBackend: NewMemoryBackend()}
	b := c.Wrap(upstream, "one").(*TieredBackend)
	body := pagePattern(3)
	key := sha256.Sum256(body)
	digest := "sha256:" + objectName(key)
	for _, bad := range []string{"", objectName(key), "sha256:../" + objectName(key), strings.ToUpper(digest), digest + "/..", digest + " ", digest[:len(digest)-1], "sha256:" + strings.Repeat("0", 64)} {
		if _, err := b.Get(ctx, bad); !errors.Is(err, ErrRange) || !errors.Is(b.Put(ctx, bad, body), ErrRange) {
			t.Fatal("accepted", bad)
		}
	}
	if !errors.Is(b.Put(ctx, digest, body[1:]), ErrCorrupt) || upstream.puts.Load() != 0 {
		t.Fatal("put corrupt")
	}
	must(t, b.Put(ctx, digest, body))
	got, err := b.Get(ctx, digest)
	must(t, err)
	if !bytes.Equal(got, body) || upstream.gets.Load() != 0 {
		t.Fatal("local GET missed")
	}
	got, total, err := b.GetRangeWithSize(ctx, key, PageSize-7, 20)
	must(t, err)
	if total != int64(len(body)) || !bytes.Equal(got, body[PageSize-7:PageSize+13]) || upstream.gets.Load() != 0 {
		t.Fatal("bad range hit")
	}
	other := c.Wrap(NewMemoryBackend(), "two").(*TieredBackend)
	if _, err := other.Get(ctx, digest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cache crossed namespaces", err)
	}
	path := filepath.Join(dir, b.prefix+objectName(key))
	must(t, os.WriteFile(path, bytes.Repeat([]byte{0}, len(body)), 0600))
	got, err = b.Get(ctx, digest)
	must(t, err)
	if !bytes.Equal(got, body) || upstream.gets.Load() != 1 {
		t.Fatal("corrupt whole hit")
	}
	// An authoritative readback can never be satisfied from disk.
	if _, err := b.Get(RequireOrigin(ctx), digest); err != nil || upstream.gets.Load() != 2 {
		t.Fatal("missed authoritative verification", err)
	}
	for _, o := range []DiskCacheOptions{{Directory: dir}, {MaxBytes: 1}, {Directory: dir, MaxBytes: -1}} {
		off, err := OpenDiskCache(o)
		if err != nil || off.Wrap(upstream, "") != upstream {
			t.Fatal("disabled tier not bypassed", err)
		}
	}
}

func TestTieredLRU(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "cache")
	cache := testCache(t, dir, 3*PageSize)
	if other, err := OpenDiskCache(DiskCacheOptions{Directory: dir, MaxBytes: PageSize}); err == nil {
		other.Close()
		t.Fatal("two owners of one ledger")
	}
	b := cache.Wrap(NewMemoryBackend(), "").(*TieredBackend)
	var pages [8][]byte
	var keys [8]Digest
	for i := range pages {
		pages[i] = bytes.Repeat([]byte{byte(i)}, PageSize)
		keys[i] = sha256.Sum256(pages[i])
	}
	for i := range 3 {
		must(t, b.PutImmutable(ctx, keys[i], pages[i]))
	}
	_, err := b.GetRange(ctx, keys[0], 17, 1)
	must(t, err)
	must(t, b.PutImmutable(ctx, keys[3], pages[3]))
	if cache.items[cachePrefix+objectName(keys[1])] != nil || len(cache.items) != 3 {
		t.Fatal("wrong LRU eviction")
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for j := range 12 {
				i := (worker + j) % len(keys)
				if err := b.PutImmutable(ctx, keys[i], pages[i]); err != nil {
					t.Error(err)
					return
				}
				got, err := b.GetRange(ctx, keys[i], 31, 104)
				if err != nil || !bytes.Equal(got, pages[i][31:135]) {
					t.Error("cache race", err)
					return
				}
			}
		})
	}
	wg.Wait()
	info, err := os.Lstat(dir)
	must(t, err)
	if info.Mode().Perm() != 0700 {
		t.Fatal("public cache")
	}
	entries, err := os.ReadDir(dir)
	must(t, err)
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		must(t, err)
		_, ok := cacheDigest(entry.Name())
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("bad entry", entry.Name())
		}
		total += info.Size()
	}
	t.Logf("8 workers: %d entries, %d / %d bytes", len(entries), total, cache.maxBytes)
	if total != cache.used || total > cache.maxBytes || len(entries) != cache.lru.Len() {
		t.Fatal("unbounded or untracked cache")
	}
	// Simulate a failed local cache write by closing the optional tier.
	must(t, cache.Close())
	must(t, b.PutImmutable(ctx, keys[0], pages[0]))
	got, err := b.GetRange(ctx, keys[0], 0, PageSize)
	must(t, err)
	if !bytes.Equal(got, pages[0]) {
		t.Fatal("lost upstream data")
	}
}

func TestTieredScanAndLinks(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "cache")
	cache := testCache(t, dir, PageSize)
	body := pagePattern(1)
	key := sha256.Sum256(body)
	b := cache.Wrap(NewMemoryBackend(), "").(*TieredBackend)
	must(t, b.PutImmutable(t.Context(), key, body))
	path := filepath.Join(dir, b.prefix+objectName(key))
	external := filepath.Join(parent, "outside")
	must(t, os.WriteFile(external, []byte("protected"), 0600))
	must(t, os.Remove(path))
	must(t, os.Symlink(external, path))
	got, err := b.GetRange(t.Context(), key, 0, 3)
	must(t, err)
	if !bytes.Equal(got, body[:3]) || string(readFile(t, external)) != "protected" {
		t.Fatal("followed symlink")
	}
	must(t, cache.Close())
	must(t, os.WriteFile(path, []byte("bad"), 0600))
	must(t, os.WriteFile(filepath.Join(dir, cacheTemp+"leftover"), body, 0600))
	cache = testCache(t, dir, PageSize)
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 0 || cache.used != 0 {
		t.Fatal("damaged or staged file survived scan")
	}
	must(t, cache.Close())
	link := filepath.Join(parent, "alias")
	must(t, os.Symlink(dir, link))
	must(t, os.Symlink(external, path))
	for i, p := range []string{link, filepath.Join(link, "child"), dir} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if c, err := OpenDiskCache(DiskCacheOptions{Directory: p, MaxBytes: PageSize}); err == nil {
				c.Close()
				t.Fatal("symlink accepted")
			}
		})
	}
}

type rejectedPut struct{ ObjectBackend }

func (rejectedPut) PutImmutable(context.Context, Digest, []byte) error { return ErrFenced }

func TestTieredThresholdAndOriginFailure(t *testing.T) {
	ctx := t.Context()
	cache, err := OpenDiskCache(DiskCacheOptions{Directory: filepath.Join(t.TempDir(), "cache"), MaxBytes: 4 * PageSize, MaxObjectBytes: PageSize})
	must(t, err)
	defer cache.Close()
	up := &objectMeter{ObjectBackend: NewMemoryBackend()}
	b := cache.Wrap(up, "")
	body := pagePattern(2)
	key := sha256.Sum256(body)
	must(t, b.PutImmutable(ctx, key, body))
	for range 2 {
		got, err := b.GetRange(ctx, key, 4, 7)
		must(t, err)
		if !bytes.Equal(got, body[4:11]) {
			t.Fatal("wrong passthrough range")
		}
	}
	if up.gets.Load() != 2 || cache.used != 0 {
		t.Fatal("oversized entry cached")
	}
	b = cache.Wrap(rejectedPut{up}, "")
	body = body[:PageSize]
	if !errors.Is(b.PutImmutable(ctx, sha256.Sum256(body), body), ErrFenced) || cache.used != 0 {
		t.Fatal("failed origin publication populated cache")
	}
}

func TestTieredConcurrentFill(t *testing.T) {
	ctx := t.Context()
	raw := NewMemoryBackend()
	up := &objectMeter{ObjectBackend: raw}
	c := testCache(t, filepath.Join(t.TempDir(), "cache"), 1<<20)
	b := c.Wrap(up, "shared")
	body := pagePattern(16)
	key := sha256.Sum256(body)
	must(t, raw.PutImmutable(ctx, key, body))
	entered, release := make(chan struct{}), make(chan struct{})
	ready, unblock := sync.OnceFunc(func() { close(entered) }), sync.OnceFunc(func() { close(release) })
	defer unblock()
	raw.SetFaults(Faults{Range: func(_ Digest, _ int64, data []byte) ([]byte, error) {
		ready()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return nil, context.DeadlineExceeded
		}
		return data, nil
	}})
	var wg sync.WaitGroup
	for j := range 16 {
		wg.Go(func() {
			off := int64(j * PageSize)
			got, err := b.GetRange(ctx, key, off, PageSize)
			if err != nil || !bytes.Equal(got, body[off:off+PageSize]) {
				t.Errorf("page %d: %v", j, err)
			}
		})
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no miss leader")
	}
	expired, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := b.GetRange(expired, key, 0, PageSize); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("cancelled waiter", err)
	}
	unblock()
	wg.Wait()
	if up.gets.Load() != 1 || up.heads.Load() != 1 || len(c.filling) != 0 || c.used != int64(len(body)) {
		t.Fatal("duplicate fetch or leaked reservation", up.gets.Load(), up.heads.Load())
	}
}

func TestTieredOriginVerification(t *testing.T) {
	ctx := t.Context()
	raw := NewMemoryBackend()
	o := options(t, raw, 1)
	o.MicroSegmentInterval = new(time.Duration)
	o.DiskCache = testCache(t, filepath.Join(t.TempDir(), "cache"), 1<<20)
	v := mount(t, o)
	must(t, v.Write(ctx, 0, pagePattern(1), true))
	raw.SetFaults(Faults{Range: func(_ Digest, _ int64, p []byte) ([]byte, error) {
		p[len(p)-1] ^= 1
		return p, nil
	}})
	if _, err := v.Seal(ctx); !errors.Is(err, ErrCorrupt) {
		t.Fatal("bad origin readback accepted", err)
	}
	m, err := raw.Current(ctx, o.VolumeID)
	must(t, err)
	if m.Root != (Digest{}) || o.DiskCache.used == 0 {
		t.Fatal("cache hit counted as publication evidence")
	}
	raw.SetFaults(Faults{})
	seal(t, v)
	_, err = PlanGC(ctx, v.opts.Backend.(*TieredBackend), GCPolicy{Grace: time.Minute})
	must(t, err)
}

func TestTieredDedicatedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	cache := testCache(t, dir, PageSize)
	raw, err := NewDirectoryBackend(dir)
	must(t, err)
	o := options(t, raw, 1)
	o.DiskCache = cache
	if v, err := Open(t.Context(), o); !errors.Is(err, ErrRange) {
		if v != nil {
			v.Close()
		}
		t.Fatal("cache may lock the authoritative directory", err)
	}
	must(t, cache.Close())
	// Refuse the whole directory before deleting even a known temp file.
	tmp := filepath.Join(dir, cacheTemp+"leftover")
	must(t, os.WriteFile(tmp, []byte("original"), 0600))
	must(t, os.WriteFile(filepath.Join(dir, "other"), []byte("unrelated"), 0600))
	if c, err := OpenDiskCache(DiskCacheOptions{Directory: dir, MaxBytes: PageSize}); !errors.Is(err, ErrCorrupt) {
		if c != nil {
			c.Close()
		}
		t.Fatal("adopted non-cache directory", err)
	}
	if string(readFile(t, tmp)) != "original" {
		t.Fatal("cleaned unrelated directory")
	}
}

func TestTieredDistinctVolumes(t *testing.T) {
	ctx := t.Context()
	store := &objectMeter{ObjectBackend: NewMemoryBackend()}
	cache := testCache(t, filepath.Join(t.TempDir(), "cache"), 2<<20)
	tier := cache.Wrap(store, "shared")
	o := options(t, tier, 1)
	a := mount(t, o)
	data := pagePattern(16)
	must(t, a.Write(ctx, 0, data, true))
	seal(t, a)
	// A second volume in the same authorized object namespace references
	// the first volume's segment under its own identity and commit hash.
	idx := a.index
	must(t, a.Close())
	id := "second"
	head, err := tier.Claim(ctx, id, o.Size, 1, true)
	must(t, err)
	w := wal{state: witness{ID: head.ID, Size: head.Size, Epoch: head.WriterEpoch}}
	idx.Header.ID = head.ID
	_, idx.Header.Chain = w.frameBytes(0, data)
	raw, err := idx.encode()
	must(t, err)
	root := sha256.Sum256(raw)
	must(t, tier.PutImmutable(ctx, root, raw))
	must(t, tier.CompareAndSwapManifest(ctx, id, 1, Digest{}, root))
	o = options(t, tier, 2)
	o.VolumeID = id
	store.gets.Store(0)
	store.heads.Store(0)
	checkData(t, mount(t, o), data)
	if store.gets.Load() != 0 || store.heads.Load() != 0 || len(cache.items) != 3 {
		t.Fatal("second volume did not share one cached segment and two distinct roots")
	}
}

func TestTieredCannotMaskMissingRecovery(t *testing.T) {
	raw := NewMemoryBackend()
	o := options(t, raw, 1)
	o.MicroSegmentInterval = new(time.Duration)
	o.DiskCache = testCache(t, filepath.Join(t.TempDir(), "cache"), 1<<20)
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, pagePattern(1), true))
	_, _, err := v.uploadNext()
	must(t, err)
	key := v.shipping.head.Tip()
	must(t, v.Close())
	if o.DiskCache.items[cachePrefix+objectName(key)] == nil {
		t.Fatal("log object never cached")
	}
	delete(raw.files, objectName(key))
	o.Directory, o.WriterEpoch, o.Create = t.TempDir(), 2, false
	refuse(t, o)
}
