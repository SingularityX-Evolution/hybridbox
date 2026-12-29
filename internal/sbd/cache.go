package sbd

import (
	"container/list"
	"context"
	"sync"
)

// Published page buffers are immutable. A nil buffer is a pinned hole.
type page struct {
	seq  uint64
	data []byte
}

type cleanPage struct {
	number uint64
	data   []byte
}

type flight struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	finished bool
	data     []byte
	err      error
}

// Volume.mu protects the dirty overlay and index for the duration of a
// lookup. The smaller cache lock lets unrelated misses proceed in parallel.
type cache struct {
	mu       sync.Mutex
	capacity int
	lru      list.List
	clean    map[uint64]*list.Element
	loading  map[uint64]*flight
}

func newCache(capacity int) *cache {
	return &cache{capacity: capacity, clean: make(map[uint64]*list.Element), loading: make(map[uint64]*flight)}
}

func (c *cache) remove(p uint64) {
	if elt := c.clean[p]; elt != nil {
		c.lru.Remove(elt)
		delete(c.clean, p)
	}
}

func (c *cache) resize(n int) {
	c.capacity = n
	for c.lru.Len() > n {
		c.remove(c.lru.Back().Value.(cleanPage).number)
	}
}

func (v *Volume) lookup(ctx context.Context, p uint64) ([]byte, error) {
	if d, ok := v.dirty[p]; ok {
		return d.data, nil
	}
	e := v.index.Pages[p]
	if e.Slot == 0 {
		return nil, nil
	}

	c := v.cache
	c.mu.Lock()
	if elem := c.clean[p]; elem != nil {
		c.lru.MoveToFront(elem)
		c.mu.Unlock()
		return elem.Value.(cleanPage).data, nil
	}
	f := c.loading[p]
	if f == nil {
		fetchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		c.loading[p] = f
		go v.fetchPage(fetchCtx, p, e, f)
	}
	f.waiters++
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		c.mu.Lock()
		if !f.finished {
			f.waiters--
			if f.waiters == 0 {
				// Let a new reader start immediately, even if the backend
				// has not returned from the abandoned request yet.
				delete(c.loading, p)
				f.cancel()
			}
		}
		c.mu.Unlock()
		return nil, ctx.Err()
	case <-f.done:
		return f.data, f.err
	}
}

func (v *Volume) fetchPage(fetchCtx context.Context, p uint64, e extent, f *flight) {
	defer f.cancel()
	f.data, f.err = getVerified(fetchCtx, v.opts.Backend, e.Segment, e.offset(), PageSize, e.Hash)
	v.finishPage(fetchCtx, p, f)
}

func (v *Volume) finishPage(fetchCtx context.Context, p uint64, f *flight) {
	c := v.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	f.finished = true
	defer close(f.done)

	// Only a registered flight has a waiter holding Volume.mu. Once the
	// last waiter leaves, even the page mapping may have changed.
	if c.loading[p] != f {
		// An interrupted fetch returns the shared context error directly.
		// A completed verification failure predates the last cancellation.
		if f.err != nil && f.err != fetchCtx.Err() {
			v.quarantined.Store(true)
		}
		return
	}
	delete(c.loading, p)
	if f.err == nil && c.capacity > 0 {
		c.clean[p] = c.lru.PushFront(cleanPage{p, f.data})
		c.resize(c.capacity)
	} else if f.err != nil && fetchCtx.Err() == nil {
		v.quarantined.Store(true)
	}
}
