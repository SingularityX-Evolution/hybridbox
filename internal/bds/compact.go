package bds

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Compact publishes a full repack at a stable cut. Writes beyond that cut
// stay in the overlay and WAL, including newer tombstones.
func (v *Volume) Compact(ctx context.Context) (Digest, error) { return v.publish(ctx, true) }

func repack(ctx context.Context, b ObjectBackend, s snapshot) error {
	// Keep only one segment of page data in staging. A dirty entry shadows
	// the old extent even when its new value is a hole.
	for p := range s.dirty {
		s.index.Pages[p] = extent{}
	}
	batch := make(map[uint64]page, pagesPerSegment)
	for _, p := range sortedPages(s.index.Pages) {
		if err := checkGuard(ctx); err != nil {
			return err
		}
		e := s.index.Pages[p]
		d, changed := s.dirty[p]
		if !changed && e.Slot != 0 {
			data, err := getVerified(ctx, b, e.Segment, e.offset(), PageSize, e.Hash)
			if err != nil {
				return err
			}
			d.data = data
		}
		if d.data == nil {
			continue
		}
		batch[p] = d
		if len(batch) == pagesPerSegment {
			if err := pack(ctx, b, s.index, batch); err != nil {
				return err
			}
			clear(batch)
		}
	}
	return pack(ctx, b, s.index, batch)
}

// GCPolicy names all pinned snapshots and readers in this namespace.
// Keep the pins fixed until Sweep completes, or discard the plan and replan.
type GCPolicy struct {
	Grace  time.Duration
	Retain []Digest
}

type inventory struct {
	heads   map[Digest]Manifest
	objects map[Digest]time.Time
	read    func(Digest) ([]byte, error)
	remove  func(Digest) error
}

// GCBackend provides a consistent view and serializes sweep with publication.
type GCBackend interface {
	withInventory(context.Context, bool, func(inventory) error) error
}

type GCPlan struct {
	store      GCBackend
	policy     GCPolicy
	marked     time.Time
	candidates map[Digest]time.Time
	now        func() time.Time
}

func (p *GCPlan) Candidates() []Digest {
	keys := slices.Collect(maps.Keys(p.candidates))
	slices.SortFunc(keys, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	return keys
}

func (p *GCPlan) unreachable(ctx context.Context, i inventory, now time.Time) (map[Digest]time.Time, error) {
	live := make(map[Digest]bool)
	owners := make(map[Digest]Digest)
	roots := slices.Clone(p.policy.Retain)
	for _, m := range i.heads {
		if m.Root != (Digest{}) {
			if _, dup := owners[m.Root]; dup {
				return nil, ErrCorrupt
			}
			owners[m.Root] = m.ID
			roots = append(roots, m.Root)
		}
	}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := i.read(root)
		if err != nil {
			return nil, err
		}
		var h indexHeader
		if err = binary.Read(bytes.NewReader(raw), order, &h); err != nil {
			return nil, ErrCorrupt
		}
		if owner, active := owners[root]; active && owner != h.ID {
			return nil, ErrCorrupt
		}
		m, ok := i.heads[h.ID]
		if !ok {
			return nil, ErrCorrupt
		}
		m.Root = root
		idx, err := decodeIndex(m, raw)
		if err != nil {
			return nil, err
		}
		live[root] = true
		for _, e := range idx.Pages {
			if e.Slot != 0 {
				live[e.Segment] = true
			}
		}
	}
	for k := range live {
		if _, ok := i.objects[k]; !ok {
			return nil, ErrCorrupt
		}
	}
	result := make(map[Digest]time.Time)
	for k, t := range i.objects {
		if !live[k] && !t.IsZero() && t.Before(now.Add(-p.policy.Grace)) {
			result[k] = t
		}
	}
	return result, nil
}

// PlanGC is read-only. A candidate must pass both the age check and a
// second full grace period in quarantine before explicit deletion.
func PlanGC(ctx context.Context, b GCBackend, policy GCPolicy) (*GCPlan, error) {
	return planGC(ctx, b, policy, time.Now)
}
func planGC(ctx context.Context, b GCBackend, policy GCPolicy, now func() time.Time) (*GCPlan, error) {
	if policy.Grace <= 0 || b == nil {
		return nil, ErrRange
	}
	policy.Retain = slices.Clone(policy.Retain)
	p := &GCPlan{store: b, policy: policy, now: now}
	err := b.withInventory(ctx, false, func(i inventory) error {
		var err error
		p.candidates, err = p.unreachable(ctx, i, now())
		return err
	})
	if err != nil {
		return nil, err
	}
	p.marked = now()
	return p, nil
}

// Sweep counts confirmed deletions even if the batch is interrupted.
// On ErrSweepPending, check the native head before attempting recovery.
func (p *GCPlan) Sweep(ctx context.Context, limit int) (int, error) {
	if limit <= 0 || limit > 1000 {
		return 0, ErrRange
	}
	if p.now().Sub(p.marked) <= p.policy.Grace || len(p.candidates) == 0 {
		return 0, nil
	}
	count := 0
	err := p.store.withInventory(ctx, true, func(i inventory) error {
		eligible, err := p.unreachable(ctx, i, p.now())
		if err != nil {
			return err
		}
		for _, k := range p.Candidates() {
			if count >= limit {
				break
			}
			if !eligible[k].Equal(p.candidates[k]) {
				continue
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			if err = i.remove(k); err != nil {
				return err
			}
			count++
		}
		return nil
	})
	return count, err
}

func parseDigest(s string) (Digest, bool) {
	var d Digest
	if len(s) != 2*len(d) {
		return d, false
	}
	n, err := hex.Decode(d[:], []byte(s))
	return d, err == nil && n == len(d) && objectName(d) == s
}

func (b *ReferenceBackend) withInventory(ctx context.Context, sweep bool, fn func(inventory) error) error {
	return b.transaction(ctx, func() error {
		inv := inventory{heads: make(map[Digest]Manifest), objects: make(map[Digest]time.Time)}
		names := make(map[string]time.Time)
		if b.dir == "" {
			for name := range b.files {
				names[name] = b.updated[name]
			}
		} else {
			entries, err := os.ReadDir(b.dir)
			if err != nil {
				return err
			}
			for _, e := range entries {
				info, err := e.Info()
				if err != nil {
					return err
				}
				if !info.Mode().IsRegular() {
					return ErrCorrupt
				}
				names[e.Name()] = info.ModTime()
			}
		}
		for name, t := range names {
			if id, ok := strings.CutPrefix(name, "head-"); ok {
				var m Manifest
				raw, err := b.read(name, 256)
				if err != nil {
					return err
				}
				if decodeRecord(raw, &m) != nil || objectName(m.ID) != id || m.WriterEpoch == 0 {
					return ErrCorrupt
				}
				inv.heads[m.ID] = m
			} else if k, ok := parseDigest(name); ok {
				inv.objects[k] = t
			}
		}
		inv.read = func(k Digest) ([]byte, error) { return b.read(objectName(k), maxObject) }
		inv.remove = func(k Digest) error {
			name := objectName(k)
			if b.dir != "" {
				return os.Remove(filepath.Join(b.dir, name))
			}
			delete(b.files, name)
			delete(b.updated, name)
			return nil
		}
		err := fn(inv)
		if sweep && b.dir != "" {
			err = errors.Join(err, syncDir(b.dir))
		}
		return err
	})
}
