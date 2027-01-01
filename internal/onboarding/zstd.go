package onboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

func (a Artifact) validateZstd() error {
	digest, err := hex.DecodeString(a.UnpackedSHA256)
	if (a.Name != "image" && a.Name != "kernel" && a.Name != "toolchains") ||
		a.Size <= 0 || a.Size > maxReleaseBytes || a.UnpackedSize <= 0 || a.UnpackedSize > maxReleaseBytes-a.Size ||
		err != nil || len(digest) != sha256.Size || strings.ToLower(a.UnpackedSHA256) != a.UnpackedSHA256 {
		return errors.New("invalid zstd component, unpacked size or SHA256")
	}
	return nil
}

// installed describes the bytes consumed by the runtime, not the wire format.
func (a Artifact) installed() Artifact {
	if a.Format == "zst" {
		a.Size, a.SHA256, a.Format = a.UnpackedSize, a.UnpackedSHA256, "file"
		a.UnpackedSize, a.UnpackedSHA256 = 0, ""
	}
	return a
}

func (a Artifact) reservation() int64 {
	if a.Format == "zst" {
		return a.Size + a.UnpackedSize
	}
	return a.Size
}

func unpackZstd(ctx context.Context, src *os.File, a Artifact, dest string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	dec, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		return err
	}
	defer dec.Close()
	out, err := os.CreateTemp(filepath.Dir(dest), ".unpack-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	h := sha256.New()
	// Read at most one extra byte, including across concatenated frames.
	stream := io.LimitReader(dec, a.UnpackedSize+1)
	buf := make([]byte, 256<<10)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := stream.Read(buf)
		if readErr != nil && readErr != io.EOF {
			return fmt.Errorf("decode %s: %w", a.Name, readErr)
		}
		if int64(n) > a.UnpackedSize-written {
			return errors.New("zstd component exceeds signed unpacked size")
		}
		h.Write(buf[:n])
		if err := sparseWrite(out, buf[:n]); err != nil {
			return err
		}
		written += int64(n)
		if readErr != nil {
			break
		}
	}
	if written != a.UnpackedSize || hex.EncodeToString(h.Sum(nil)) != a.UnpackedSHA256 {
		return fmt.Errorf("%s failed unpacked size or SHA256 verification", a.Name)
	}
	// Seeking over a final run of zeroes does not grow a file.
	if err = out.Truncate(written); err != nil {
		return err
	}
	if a.Name == "toolchains" {
		if err = out.Chmod(0444); err != nil {
			return err
		}
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(out.Name(), dest)
}

// Coalesce adjacent blocks so a multi-GiB hole needs one seek per buffer.
func sparseWrite(out *os.File, data []byte) error {
	var zero [4096]byte
	for len(data) > 0 {
		n := min(len(data), len(zero))
		hole := bytes.Equal(data[:n], zero[:n])
		for n < len(data) {
			size := min(len(data)-n, len(zero))
			if bytes.Equal(data[n:n+size], zero[:size]) != hole {
				break
			}
			n += size
		}
		var err error
		if hole {
			_, err = out.Seek(int64(n), io.SeekCurrent)
		} else {
			_, err = out.Write(data[:n])
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
