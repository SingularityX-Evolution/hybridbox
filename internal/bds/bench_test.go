package bds

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkTieredVerifiedRange(b *testing.B) {
	c, err := OpenDiskCache(DiskCacheOptions{Directory: filepath.Join(b.TempDir(), "cache"), MaxBytes: 4 << 20})
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	store := &objectMeter{ObjectBackend: NewMemoryBackend()}
	tier := c.Wrap(store, "")
	data := pagePattern(256)
	key := sha256.Sum256(data)
	if err = tier.PutImmutable(b.Context(), key, data); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(PageSize)
	for b.Loop() {
		if _, err := tier.GetRange(b.Context(), key, segmentHeader+17*PageSize, PageSize); err != nil {
			b.Fatal(err)
		}
	}
	if store.gets.Load() != 0 || store.heads.Load() != 0 {
		b.Fatal("unexpected origin read")
	}
}

// Compare identical local FUA work with uploads off and with a worker
// held inside an object PUT for the entire timed interval.
func BenchmarkRecoveryBarrier(b *testing.B) {
	for _, mode := range []string{"disabled", "blocked-upload"} {
		b.Run(mode, func(b *testing.B) {
			ready := make(chan struct{})
			up := &shippingStore{ReferenceBackend: NewMemoryBackend(), onPut: func(ctx context.Context, _ Digest, _ []byte) error {
				close(ready)
				<-ctx.Done()
				return ctx.Err()
			}}
			period := time.Duration(0)
			if mode == "blocked-upload" {
				period = time.Hour
			}
			v, err := Open(b.Context(), Options{Backend: up, Directory: b.TempDir(), VolumeID: "bench", Size: 1 << 20, Create: true, WriterEpoch: 1, CachePages: 8,
				MicroSegmentInterval: &period, MicroSegmentBytes: 1 << 20})
			if err != nil {
				b.Fatal(err)
			}
			defer v.Close()
			data := pagePattern(256)
			if err = v.Write(b.Context(), 0, data, true); err != nil {
				b.Fatal(err)
			}
			if period > 0 {
				select {
				case <-ready:
				case <-time.After(5 * time.Second):
					b.Fatal("worker did not enter PUT")
				}
			}
			b.SetBytes(PageSize)
			for b.Loop() {
				if err := v.Write(b.Context(), 0, data[:PageSize], true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
