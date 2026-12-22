package snapshot

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	streamMagic        = "HBXS"
	streamVersion      = byte(1)
	frameTypeEntry     = byte(1)
	frameTypeEOF       = byte(2)
	maxFrameHeaderSize = 64 << 10
)

// FrameWriter encodes workspace entries and raw file bytes as a self-delimited
// binary stream with an explicit EOF marker so truncated pipes fail closed.
type FrameWriter struct {
	bw          *bufio.Writer
	wroteHeader bool
	closed      bool
}

// NewFrameWriter creates a streaming workspace encoder over w.
func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{bw: bufio.NewWriterSize(w, 64<<10)}
}

func (w *FrameWriter) ensureHeader() error {
	if w.wroteHeader {
		return nil
	}
	if _, err := w.bw.Write([]byte{streamMagic[0], streamMagic[1], streamMagic[2], streamMagic[3], streamVersion}); err != nil {
		return err
	}
	w.wroteHeader = true
	return nil
}

// WriteEntry writes one validated SnapshotEntry and, for regular files, copies
// exact entry.Size bytes from content. ChunkDigests are stripped from the wire
// header so arbitrarily large files never overflow the 64 KiB frame header cap.
func (w *FrameWriter) WriteEntry(entry protocol.SnapshotEntry, content io.Reader) error {
	if w.closed {
		return errors.New("frame writer already closed")
	}
	if err := validateEntryHeader(entry); err != nil {
		return err
	}
	if err := w.ensureHeader(); err != nil {
		return err
	}
	wireEntry := entry
	wireEntry.ChunkDigests = nil
	header, err := json.Marshal(wireEntry)
	if err != nil {
		return err
	}
	if len(header) > maxFrameHeaderSize {
		return errors.New("snapshot entry header exceeds limit")
	}
	var prefix [5]byte
	prefix[0] = frameTypeEntry
	binary.BigEndian.PutUint32(prefix[1:5], uint32(len(header)))
	if _, err := w.bw.Write(prefix[:]); err != nil {
		return err
	}
	if _, err := w.bw.Write(header); err != nil {
		return err
	}
	if entry.Type == "file" && entry.Size > 0 {
		if content == nil {
			return errors.New("missing file content reader")
		}
		n, err := io.CopyN(w.bw, content, entry.Size)
		if err != nil {
			return err
		}
		if n != entry.Size {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Close writes the explicit EOF frame and flushes buffered output.
func (w *FrameWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.ensureHeader(); err != nil {
		return err
	}
	var eofFrame [5]byte
	eofFrame[0] = frameTypeEOF
	if _, err := w.bw.Write(eofFrame[:]); err != nil {
		return err
	}
	return w.bw.Flush()
}

// WriteFrameStream encodes entries using open for each regular file and always
// closes each returned ReadCloser, including on error.
func WriteFrameStream(ctx context.Context, out io.Writer, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	fw := NewFrameWriter(out)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Type == "file" && entry.Size > 0 {
			rc, err := open(entry)
			if err != nil {
				return err
			}
			werr := fw.WriteEntry(entry, rc)
			cerr := rc.Close()
			if werr != nil {
				return werr
			}
			if cerr != nil {
				return cerr
			}
		} else {
			if err := fw.WriteEntry(entry, nil); err != nil {
				return err
			}
		}
	}
	return fw.Close()
}

// ReadFrameStream decodes a workspace frame stream, enforces anti-bomb limits,
// and requires an explicit EOF frame before succeeding.
func ReadFrameStream(ctx context.Context, in io.Reader, limits TreeLimits, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	limits = limits.normalize()
	br := bufio.NewReaderSize(in, 64<<10)
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return errors.New("truncated workspace stream header")
	}
	if string(hdr[:4]) != streamMagic || hdr[4] != streamVersion {
		return errors.New("invalid workspace stream header")
	}
	var count int
	var totalBytes int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var prefix [5]byte
		if _, err := io.ReadFull(br, prefix[:]); err != nil {
			return errors.New("unexpected end of workspace stream")
		}
		length := binary.BigEndian.Uint32(prefix[1:5])
		switch prefix[0] {
		case frameTypeEOF:
			if length != 0 {
				return errors.New("invalid EOF frame")
			}
			return nil
		case frameTypeEntry:
			if length == 0 || length > maxFrameHeaderSize {
				return errors.New("invalid entry frame length")
			}
			raw := make([]byte, length)
			if _, err := io.ReadFull(br, raw); err != nil {
				return errors.New("truncated entry frame header")
			}
			var entry protocol.SnapshotEntry
			if err := json.Unmarshal(raw, &entry); err != nil {
				return errors.New("corrupt entry frame JSON")
			}
			if err := validateEntryHeader(entry); err != nil {
				return err
			}
			count++
			if count > limits.MaxEntries {
				return errors.New("workspace stream entry count exceeds limit")
			}
			if entry.Type == "file" {
				if entry.Size > limits.MaxFileBytes || entry.Size > limits.MaxLogicalBytes-totalBytes {
					return errors.New("workspace stream size exceeds limit")
				}
				totalBytes += entry.Size
				lr := &io.LimitedReader{R: br, N: entry.Size}
				if err := emit(entry, lr); err != nil {
					return err
				}
				if lr.N > 0 {
					if _, err := io.Copy(io.Discard, lr); err != nil {
						return err
					}
				}
				if lr.N != 0 {
					return errors.New("truncated workspace file payload")
				}
			} else {
				if err := emit(entry, nil); err != nil {
					return err
				}
			}
		default:
			return errors.New("unknown workspace frame type")
		}
	}
}
