package bds

import (
	"bytes"
	"container/list"
	"context"
	"sync"
)

// Each entry owns exactly one immutable page, never a slice of a read-ahead
// window or WAL frame. The two lists share a single page budget.
type cachedPage struct {
	number uint64
	data   []byte
}

type pageLRU struct {
	list.List
	byPage map[uint64]*list.Element
}

func (l *pageLRU) get(p uint64) []byte {
	if el := l.byPage[p]; el != nil {
		l.MoveToFront(el)
		return el.Value.(cachedPage).data
	}
	return nil
}

func (l *pageLRU) remove(p uint64) {
	if el := l.byPage[p]; el != nil {
		l.Remove(el)
		delete(l.byPage, p)
	}
}

func (l *pageLRU) add(p uint64, data []byte) {
	l.byPage[p] = l.PushFront(cachedPage{p, data})
}

func (l *pageLRU) evict() { l.remove(l.Back().Value.(cachedPage).number) }

type flight struct {
	first    uint64
	pages    []extent
	bounds   *segmentBounds
	start    sync.Once
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	waiters  int
	finished bool
	data     []byte
	bad      []bool
	err      error
}

// Volume.mu protects mappings, the WAL fd and exclusive changes to both
// lists. Parallel readers take cache.mu second. The last waiter can detach
// under cache.mu alone. No lock is held while waiting for remote I/O.
type cache struct {
	mu         sync.Mutex
	capacity   int
	clean, hot pageLRU
	loading    map[uint64]*flight
}

func newCache(capacity int) *cache {
	c := &cache{capacity: capacity, loading: make(map[uint64]*flight)}
	c.clean.byPage = make(map[uint64]*list.Element)
	c.hot.byPage = make(map[uint64]*list.Element)
	return c
}

func (c *cache) putDirty(p uint64, data []byte) {
	c.hot.remove(p)
	c.reserve(1)
	c.hot.add(p, data)
}

// Reserve a whole verified window in one pass. Otherwise each speculative
// insertion could evict the preceding one when hot dirty pages fill the cache.
func (c *cache) reserve(n int) {
	for c.hot.Len()+c.clean.Len()+n > c.capacity {
		if c.clean.Len() != 0 {
			c.clean.evict()
		} else {
			c.hot.evict()
		}
	}
}

func (c *cache) retire(old, next index) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for p := range c.clean.byPage {
		if old.Pages[p] != next.Pages[p] {
			c.clean.remove(p)
		}
	}
	for p := range c.loading {
		if old.Pages[p] != next.Pages[p] {
			delete(c.loading, p)
		}
	}
}

// lookup runs with Volume.mu held (shared or exclusive). The caller must
// release it before starting or joining a remote flight.
func (v *Volume) lookup(ctx context.Context, p uint64) ([]byte, *flight, error) {
	c := v.cache
	if d, ok := v.dirty[p]; ok {
		c.mu.Lock()
		data := c.hot.get(p)
		c.mu.Unlock()
		if data == nil {
			data = make([]byte, PageSize)
			if err := d.read(v.log.file, p, data); err != nil {
				v.quarantined.Store(true)
				return nil, nil, err
			}
			if !d.hole() {
				c.mu.Lock()
				c.putDirty(p, data)
				c.mu.Unlock()
			}
		}
		return data, nil, nil
	}
	e := v.index.Pages[p]
	switch e.Slot {
	case 0:
		return nil, nil, nil
	case inlineSlot:
		data := v.index.inline[p]
		if len(data) != PageSize {
			v.quarantined.Store(true)
			return nil, nil, ErrCorrupt
		}
		return data, nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if data := c.clean.get(p); data != nil {
		return data, nil, nil
	}
	f := c.loading[p]
	if f == nil {
		// Preserve the initiating request's values. Each waiter binds its
		// own cancellation in wait, including the listener connection.
		fetchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		if v.ephemeral != nil {
			v.ephemeral.refs[e.Segment]++
			v.ephemeral.fetches.Add(1)
		}
		f = &flight{first: p, bounds: v.index.segments[e.Segment], ctx: fetchCtx, cancel: cancel, done: make(chan struct{})}
		// Reserve every page before releasing cache.mu. A later request can
		// join at any slot, or stop its own window at this reservation.
		for j := range v.readAheadPages {
			q := p + uint64(j)
			next := v.index.Pages[q]
			if _, dirty := v.dirty[q]; dirty || next.Segment != e.Segment || next.Slot != e.Slot+uint32(j) ||
				c.clean.byPage[q] != nil || c.loading[q] != nil {
				break
			}
			f.pages = append(f.pages, next)
			c.loading[q] = f
		}
	}
	f.waiters++
	return nil, f, nil
}

// The listener context is one waiter. Disconnecting the leader must not
// cancel a live follower. Volume shutdown cancels the shared context too.
func (v *Volume) wait(ctx context.Context, f *flight) error {
	f.start.Do(func() { go v.fetch(f) })
	select {
	case <-ctx.Done():
	case <-v.ioCtx.Done():
	case <-f.done:
		return f.err
	}
	c := v.cache
	c.mu.Lock()
	if !f.finished {
		f.waiters--
		if f.waiters == 0 {
			for j := range f.pages {
				p := f.first + uint64(j)
				if c.loading[p] == f {
					delete(c.loading, p)
				}
			}
			f.cancel()
		}
	}
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return v.ioCtx.Err()
}

func (v *Volume) fetch(f *flight) {
	if v.ephemeral != nil {
		defer v.ephemeral.fetches.Done()
	}
	defer f.cancel()
	stop := context.AfterFunc(v.ioCtx, f.cancel)
	defer stop()
	if v.ioCtx.Err() != nil {
		f.cancel()
	}
	e := f.pages[0]
	n := int64(len(f.pages) * PageSize)
	f.data, f.err = getVerified(f.ctx, v.opts.Backend, e.Segment, e.offset(), n, e.Hash, f.bounds)
	if f.err == nil {
		for j := 1; j < len(f.pages); j++ {
			if !equalHash(f.data[j*PageSize:(j+1)*PageSize], f.pages[j].Hash) {
				if f.bad == nil {
					f.bad = make([]bool, len(f.pages))
				}
				f.bad[j] = true
			}
		}
	}
	v.finishFlight(f)
}

func (v *Volume) finishFlight(f *flight) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	c := v.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if v.ephemeral != nil {
		v.ephemeral.refs[f.pages[0].Segment]--
	}
	f.finished = true
	defer close(f.done)
	// A completed failure predates any subsequent last-waiter cancellation.
	if f.err != nil && f.err != f.ctx.Err() {
		v.quarantined.Store(true)
	}
	var ready [pagesPerSegment]uint16
	n := 0
	for j := range f.pages {
		p := f.first + uint64(j)
		if c.loading[p] != f {
			continue
		}
		delete(c.loading, p)
		_, dirty := v.dirty[p]
		if f.err != nil || f.ctx.Err() != nil || v.closing || dirty || v.index.Pages[p] != f.pages[j] ||
			(f.bad != nil && f.bad[j]) || n == c.capacity {
			continue
		}
		ready[n] = uint16(j)
		n++
	}
	c.reserve(n)
	// Insert in reverse order to keep the demanded page most recent.
	for n > 0 {
		n--
		j := int(ready[n])
		c.clean.add(f.first+uint64(j), bytes.Clone(f.data[j*PageSize:(j+1)*PageSize]))
	}
}

// Only a demanded corrupt page fails the read. Speculative failures were
// excluded from the cache and will be fetched again if requested later.
func (v *Volume) flightPage(f *flight, p uint64) ([]byte, error) {
	j := int(p - f.first)
	if f.bad != nil && f.bad[j] {
		v.quarantined.Store(true)
		return nil, ErrCorrupt
	}
	return f.data[j*PageSize : (j+1)*PageSize], nil
}

// admissionMu excludes other mutations while the read-modify-write drops
// mu. A concurrent Seal can change the packing but not the logical bytes.
func (v *Volume) readForWrite(ctx context.Context, p uint64) ([]byte, error) {
	data, f, err := v.lookup(ctx, p)
	if f == nil {
		return data, err
	}
	v.mu.Unlock()
	err = v.wait(ctx, f)
	v.mu.Lock()
	if err != nil {
		return nil, err
	}
	if err = v.healthy(); err != nil {
		return nil, err
	}
	if v.closing {
		return nil, ErrFenced
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return v.flightPage(f, p)
}
