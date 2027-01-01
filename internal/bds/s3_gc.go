package bds

import (
	"context"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"time"
)

// ErrSweepPending means a native sweep may still own the manifest.
var ErrSweepPending = errors.New("bds: reconcile outstanding object sweep before publication")

// ReconcileSweep clears a stranded native sweep after verifying all live
// data. The operator must first quiesce the old collector and confirm that
// no pending DELETE can arrive later. Supply every pinned root in retain.
func (b *S3Backend) ReconcileSweep(ctx context.Context, retain ...Digest) error {
	if b.cfg.ManifestStore != nil {
		return ErrConflict
	}
	h, tag, err := b.readHead(ctx)
	if err != nil {
		return err
	}
	if h.Sweeping == 0 {
		return ErrConflict
	}
	m := h.Manifest
	for j, root := range append([]Digest{h.Root}, retain...) {
		m.Root = root
		idx, err := loadIndex(ctx, b, m)
		if err != nil {
			return errors.Join(ErrSweepPending, err)
		}
		if j == 0 && m.Recovery.Count != 0 {
			if err := verifyRecovery(ctx, originReader(ctx, b), m, RecoveryHead{}, idx.Header, nil); err != nil {
				return errors.Join(ErrSweepPending, err)
			}
		}
		if err := verifySegments(ctx, b, idx); err != nil {
			return errors.Join(ErrSweepPending, err)
		}
	}
	h.Sweeping = 0
	if _, err := b.setHead(ctx, h, tag); err != nil {
		return errors.Join(ErrSweepPending, err)
	}
	return nil
}

func (b *S3Backend) listObjects(ctx context.Context) (map[Digest]time.Time, error) {
	prefix := b.prefix + "objects/"
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	objects := make(map[Digest]time.Time)
	for {
		r, err := b.request(ctx, "GET", "", q, nil, nil, 4<<20)
		if err != nil {
			return nil, err
		}
		var page struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []struct {
				Key          string
				LastModified time.Time
			}
			IsTruncated           *bool
			NextContinuationToken string
		}
		if xml.Unmarshal(r.body, &page) != nil || page.IsTruncated == nil {
			return nil, ErrCorrupt
		}
		for _, item := range page.Contents {
			name, ok := strings.CutPrefix(item.Key, prefix)
			key, valid := parseDigest(name)
			_, dup := objects[key]
			if !ok || !valid || dup || item.LastModified.IsZero() {
				return nil, ErrCorrupt
			}
			// LastModified can have only second precision. Round up, never down.
			objects[key] = item.LastModified.Add(time.Second)
		}
		if !*page.IsTruncated {
			return objects, nil
		}
		if page.NextContinuationToken == "" || len(page.Contents) == 0 {
			return nil, ErrCorrupt
		}
		q.Set("continuation-token", page.NextContinuationToken)
	}
}

func (b *S3Backend) withInventory(ctx context.Context, sweep bool, fn func(inventory) error) error {
	// A delegated authority must provide its own transaction spanning all
	// manifests, pending publications and snapshot pins.
	if b.cfg.ManifestStore != nil {
		return ErrConflict
	}
	h, tag, err := b.head(ctx)
	if err != nil {
		return err
	}
	objects, err := b.listObjects(ctx)
	if err != nil {
		return err
	}
	locked, uncertain := false, false
	i := inventory{heads: map[Digest]Manifest{h.ID: h.Manifest}, objects: objects}
	i.read = originReader(ctx, b)
	i.remove = func(key Digest) error {
		if !sweep {
			return ErrConflict
		}
		if !locked {
			if h.Serial >= ^uint64(0)-1 {
				return ErrFull
			}
			h.Sweeping = 1
			tag, err = b.setHead(ctx, h, tag)
			if err != nil {
				return errors.Join(ErrSweepPending, err)
			}
			if !validETag(tag) {
				return ErrSweepPending
			}
			h.Serial++
			locked = true
		}
		// There is no automatic retry for DELETE. A late delete after an
		// ambiguous response must never race a new publisher reusing the key.
		if err := ctx.Err(); err != nil {
			return err
		}
		reply, err := b.request(ctx, "DELETE", blobKey(key), nil, nil, nil, 0)
		uncertain = reply.dispatched && err != nil
		return err
	}
	err = fn(i)
	if uncertain {
		return errors.Join(ErrSweepPending, err)
	}
	if locked {
		// Completed deletes still need a release after caller cancellation.
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.cfg.Timeout)
		defer cancel()
		h.Sweeping = 0
		_, unlockErr := b.setHead(unlockCtx, h, tag)
		if unlockErr != nil {
			return errors.Join(ErrSweepPending, err, unlockErr)
		}
	}
	return err
}
