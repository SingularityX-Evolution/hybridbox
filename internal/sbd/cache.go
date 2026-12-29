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
	done chan struct{}
	data []byte
	err  error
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
	if f := c.loading[p]; f != nil {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.done:
			return f.data, f.err
		}
	}
	f := &flight{done: make(chan struct{})}
	c.loading[p] = f
	c.mu.Unlock()

	f.data, f.err = getVerified(ctx, v.opts.Backend, e.Segment, e.offset(), PageSize, e.Hash)
	c.mu.Lock()
	if f.err == nil && c.capacity > 0 {
		c.clean[p] = c.lru.PushFront(cleanPage{p, f.data})
		c.resize(c.capacity)
	} else if f.err != nil && ctx.Err() == nil {
		v.quarantined.Store(true)
	}
	delete(c.loading, p)
	close(f.done)
	c.mu.Unlock()
	return f.data, f.err
}
