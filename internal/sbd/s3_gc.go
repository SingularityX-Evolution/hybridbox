package sbd

import (
	"context"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"time"
)

var errSweepPending = errors.New("sbd: reconcile outstanding object sweep before publication")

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
	i.read = func(key Digest) ([]byte, error) { return loadObject(ctx, b, key, maxObject) }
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
				return errors.Join(errSweepPending, err)
			}
			if !validETag(tag) {
				return errSweepPending
			}
			h.Serial++
			locked = true
		}
		// There is no automatic retry for DELETE. A late delete after an
		// ambiguous response must never race a new publisher reusing the key.
		_, err := b.request(ctx, "DELETE", blobKey(key), nil, nil, nil, 0)
		uncertain = err != nil
		return err
	}
	err = fn(i)
	if uncertain {
		return errors.Join(errSweepPending, err)
	}
	if locked {
		h.Sweeping = 0
		_, unlockErr := b.setHead(ctx, h, tag)
		if unlockErr != nil {
			return errors.Join(errSweepPending, err, unlockErr)
		}
	}
	return err
}
