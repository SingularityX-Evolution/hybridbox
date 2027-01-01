package bds

import (
	"context"
	"strings"
)

// TieredBackend caches immutable content only. Head, claims and every
// publication predicate still go to the authority.
type TieredBackend struct {
	ObjectBackend
	cache  *DiskCache
	prefix string
}

var _ ObjectBackend = (*TieredBackend)(nil)
var _ SizedRangeReader = (*TieredBackend)(nil)

// Wrap returns the original backend when disabled. Share a scope only
// between callers already authorized for the same immutable namespace.
func (c *DiskCache) Wrap(b ObjectBackend, scope string) ObjectBackend {
	if c == nil || b == nil {
		return b
	}
	prefix := cachePrefix
	if scope != "" {
		prefix += objectName(volumeKey(scope)) + "-"
	}
	return &TieredBackend{ObjectBackend: b, cache: c, prefix: prefix}
}

func (b *TieredBackend) CloseIdleConnections() {
	if pool, ok := b.ObjectBackend.(interface{ CloseIdleConnections() }); ok {
		pool.CloseIdleConnections()
	}
}

func contentKey(s string) (Digest, error) {
	hex, ok := strings.CutPrefix(s, "sha256:")
	key, valid := parseDigest(hex)
	if !ok || !valid || key == (Digest{}) {
		return Digest{}, ErrRange
	}
	return key, nil
}

func (b *TieredBackend) Put(ctx context.Context, digest string, body []byte) error {
	key, err := contentKey(digest)
	if err != nil {
		return err
	}
	return b.PutImmutable(ctx, key, body)
}

func (b *TieredBackend) Get(ctx context.Context, digest string) ([]byte, error) {
	key, err := contentKey(digest)
	if err != nil {
		return nil, err
	}
	return b.whole(ctx, key, maxObject)
}

func (b *TieredBackend) PutImmutable(ctx context.Context, key Digest, data []byte) error {
	if len(data) == 0 || len(data) > maxObject || !equalHash(data, key) {
		return ErrCorrupt
	}
	if err := b.ObjectBackend.PutImmutable(ctx, key, data); err != nil {
		return err
	}
	b.cache.save(b.prefix+objectName(key), key, data)
	return nil
}

// Publication readback and recovery-chain verification must not accept a
// cache copy as evidence that a durable object exists at the origin.
type originKey struct{}

func RequireOrigin(ctx context.Context) context.Context {
	return context.WithValue(ctx, originKey{}, true)
}

func originRequired(ctx context.Context) bool { return ctx.Value(originKey{}) == true }

func (b *TieredBackend) whole(ctx context.Context, key Digest, limit int64) ([]byte, error) {
	data, _, err := b.fetch(ctx, key, 0, 0, limit)
	return data, err
}

func (b *TieredBackend) GetRange(ctx context.Context, key Digest, off, n int64) ([]byte, error) {
	data, _, err := b.GetRangeWithSize(ctx, key, off, n)
	return data, err
}

func (b *TieredBackend) GetRangeWithSize(ctx context.Context, key Digest, off, n int64) ([]byte, int64, error) {
	if off < 0 || n <= 0 || n > maxObject || off > maxObject-n {
		return nil, 0, ErrRange
	}
	return b.fetch(ctx, key, off, n, maxObject)
}

// Only the miss leader performs network I/O. A cancelled leader releases
// its reservation so other, independently authorized readers can retry.
func (b *TieredBackend) fetch(ctx context.Context, key Digest, off, n, limit int64) ([]byte, int64, error) {
	c := b.cache
	name := b.prefix + objectName(key)
	if err := checkGuard(ctx); err != nil {
		return nil, 0, err
	}
	if !originRequired(ctx) {
		for {
			c.mu.Lock()
			if data, total := c.readLocked(name, key, off, n); data != nil {
				c.mu.Unlock()
				if total > limit {
					return nil, 0, ErrCorrupt
				}
				return data, total, checkGuard(ctx)
			}
			wait := c.filling[name]
			if wait == nil {
				c.filling[name] = make(chan struct{})
				c.mu.Unlock()
				defer func() {
					c.mu.Lock()
					close(c.filling[name])
					delete(c.filling, name)
					c.mu.Unlock()
				}()
				break
			}
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			case <-wait:
			}
		}
	}
	if n == 0 {
		data, err := loadObject(ctx, b.ObjectBackend, key, limit)
		if err != nil {
			return nil, 0, err
		}
		c.save(name, key, data)
		return data, int64(len(data)), checkGuard(ctx)
	}
	// The page reader owns the retry budget. Widen a cacheable miss once,
	// never nest a second verification loop inside each range attempt.
	size, err := b.ObjectBackend.Head(ctx, key)
	if err != nil {
		return nil, 0, err
	}
	if size <= 0 || size > limit {
		return nil, 0, ErrCorrupt
	}
	if off+n > size {
		return nil, 0, ErrRange
	}
	start, length := off, n
	if size <= c.maxObject {
		start, length = 0, size
	}
	var data []byte
	if r, ok := b.ObjectBackend.(SizedRangeReader); ok {
		var total int64
		data, total, err = r.GetRangeWithSize(ctx, key, start, length)
		if err == nil && total != size {
			return nil, 0, ErrCorrupt
		}
	} else {
		data, err = b.ObjectBackend.GetRange(ctx, key, start, length)
	}
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) != length {
		return nil, 0, ErrCorrupt
	}
	if length == size {
		if !equalHash(data, key) {
			return nil, 0, ErrCorrupt
		}
		c.save(name, key, data)
		data = data[off : off+n : off+n]
	}
	return data, size, checkGuard(ctx)
}

// A disposable copy never participates in the reachability proof.
func (b *TieredBackend) withInventory(ctx context.Context, sweep bool, fn func(inventory) error) error {
	backend, ok := b.ObjectBackend.(GCBackend)
	if !ok {
		return ErrConflict
	}
	return backend.withInventory(ctx, sweep, fn)
}
