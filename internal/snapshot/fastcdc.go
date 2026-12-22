// Package snapshot implements Type A cross-platform encrypted workspace snapshots
// using FastCDC content-defined chunking, envelope AEAD encryption, canonical
// file-tree validation, and dual-mode presigned object storage.
package snapshot

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

const (
	DefaultMinChunkSize = 256 << 10 // 256 KiB
	DefaultAvgChunkSize = 1 << 20   // 1 MiB
	DefaultMaxChunkSize = 4 << 20   // 4 MiB
)

// ChunkerConfig defines FastCDC chunk boundary limits.
type ChunkerConfig struct {
	MinSize int
	AvgSize int
	MaxSize int
}

// DefaultChunkerConfig returns the standard Type A FastCDC parameters.
func DefaultChunkerConfig() ChunkerConfig {
	return ChunkerConfig{
		MinSize: DefaultMinChunkSize,
		AvgSize: DefaultAvgChunkSize,
		MaxSize: DefaultMaxChunkSize,
	}
}

func (c ChunkerConfig) normalize() (ChunkerConfig, error) {
	if c == (ChunkerConfig{}) {
		c = DefaultChunkerConfig()
	}
	if c.MinSize < 64 || c.AvgSize < c.MinSize || c.MaxSize < c.AvgSize || c.MaxSize > 16<<20 {
		return ChunkerConfig{}, errors.New("invalid FastCDC chunker configuration")
	}
	return c, nil
}

// gearTable is a deterministic 256-entry 64-bit Gear hash table derived once
// from SHA-256 so chunk boundaries are identical across all architectures.
var gearTable = func() [256]uint64 {
	var table [256]uint64
	var seed [32]byte
	seed = sha256.Sum256([]byte("hybridbox-fastcdc-gear-v1"))
	for i := range table {
		var buf [34]byte
		copy(buf[:32], seed[:])
		buf[32] = byte(i)
		buf[33] = 0x5a
		sum := sha256.Sum256(buf[:])
		table[i] = binary.LittleEndian.Uint64(sum[:8])
	}
	return table
}()

// fastCDCMasks computes normalized chunking masks (NC=2) targeting AvgSize.
// Top bits of the Gear fingerprint mix the trailing rolling window.
func fastCDCMasks(avgSize int) (maskS, maskL uint64) {
	log2Avg := bits.Len(uint(avgSize)) - 1
	if log2Avg < 6 {
		log2Avg = 6
	}
	smallBits := log2Avg + 2
	if smallBits > 60 {
		smallBits = 60
	}
	largeBits := log2Avg - 2
	if largeBits < 4 {
		largeBits = 4
	}
	maskS = ^uint64(0) << (64 - uint(smallBits))
	maskL = ^uint64(0) << (64 - uint(largeBits))
	return maskS, maskL
}

// ChunkReader splits r into content-defined chunks using FastCDC and invokes
// emit for each non-empty chunk slice. The slice passed to emit is owned by
// the chunker and must be copied if retained after emit returns.
func ChunkReader(r io.Reader, cfg ChunkerConfig, emit func([]byte) error) (int64, error) {
	cfg, err := cfg.normalize()
	if err != nil {
		return 0, err
	}
	maskS, maskL := fastCDCMasks(cfg.AvgSize)
	buf := make([]byte, cfg.MaxSize)
	buffered := 0
	eof := false
	var total int64

	for {
		for !eof && buffered < cfg.MaxSize {
			n, rerr := r.Read(buf[buffered:])
			if n > 0 {
				buffered += n
			}
			if rerr == io.EOF {
				eof = true
				break
			}
			if rerr != nil {
				return total, rerr
			}
		}
		if buffered == 0 {
			return total, nil
		}
		cut := findCutPoint(buf[:buffered], cfg.MinSize, cfg.AvgSize, cfg.MaxSize, maskS, maskL)
		if err := emit(buf[:cut]); err != nil {
			return total, err
		}
		total += int64(cut)
		remaining := buffered - cut
		if remaining > 0 {
			copy(buf, buf[cut:buffered])
		}
		buffered = remaining
		if buffered == 0 && eof {
			return total, nil
		}
	}
}

func findCutPoint(data []byte, minSize, avgSize, maxSize int, maskS, maskL uint64) int {
	n := len(data)
	if n <= minSize {
		return n
	}
	if n > maxSize {
		n = maxSize
	}
	normalLimit := avgSize
	if normalLimit > n {
		normalLimit = n
	}
	var fp uint64
	i := minSize
	for ; i < normalLimit; i++ {
		fp = (fp << 1) + gearTable[data[i]]
		if (fp & maskS) == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		fp = (fp << 1) + gearTable[data[i]]
		if (fp & maskL) == 0 {
			return i + 1
		}
	}
	return n
}
