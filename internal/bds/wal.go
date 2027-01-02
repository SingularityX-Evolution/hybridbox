package bds

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	stateFile     = "witness"
	stateMagic    = "BDSWAL01"
	frameMagic    = "BDS1"
	frameHeader   = 4 + 8 + 8 + 4 + sha256.Size
	frameOverhead = frameHeader + sha256.Size
)

// The independent durable witness detects the loss of even a whole number
// of acknowledged frames. Base selects exactly one WAL generation.
type witness struct {
	Magic       [8]byte
	ID          Digest
	Size, Epoch uint64
	Root        Digest
	Base        uint64
	BaseChain   Digest
	Stable      uint64
	StableChain Digest
}

type wal struct {
	check func() error
	dir   fileDir
	file  *os.File
	state witness
	seq   uint64
	chain Digest
	end   int64
}

func (w witness) name() string { return fmt.Sprintf("%016x.wal", w.Base) }

func (w *wal) open() error {
	var err error
	w.file, err = w.dir.open(w.state.name(), os.O_RDWR)
	return err
}

// reclaim runs only after a successful mount, under the directory lock.
// An interrupted cleanup is safe to retry on the next successful mount.
func (w *wal) reclaim() {
	// Fresh local disks never recover an older generation.
	if w.dir.root != nil {
		return
	}
	entries, err := os.ReadDir(w.dir.path)
	if err != nil {
		return
	}
	current := w.state.name()
	for _, entry := range entries {
		name := entry.Name()
		if name == current || !entry.Type().IsRegular() {
			continue
		}
		if !strings.HasPrefix(name, ".pending-") && !strings.HasPrefix(name, ".rotate-") {
			number, ok := strings.CutSuffix(name, ".wal")
			if !ok || len(number) != 16 {
				continue
			}
			base, err := strconv.ParseUint(number, 16, 64)
			if err != nil || base >= w.state.Base {
				continue
			}
		}
		_ = w.dir.remove(name)
	}
}

// Normal seals retire the old file immediately. Recovery defers retirement
// until Open has validated and installed the complete recovered generation.
func (w *wal) checkpoint(root Digest, h indexHeader, cut int64) error {
	if w.state.Base == h.Seq {
		// Repacking an already sealed root leaves the WAL generation intact.
		if cut != 0 || h.Chain != w.state.BaseChain {
			return ErrCorrupt
		}
		next := w.state
		next.Root = root
		if err := w.dir.replace(stateFile, checkedRecord(next), w.check); err != nil {
			return err
		}
		w.state = next
		return nil
	}
	old := w.state.name()
	if err := w.rotate(root, h, cut); err != nil {
		return err
	}
	if err := w.dir.remove(old); err != nil {
		return err
	}
	return w.dir.sync()
}

// Switch generations only after remote CAS. The data file must be durable
// under its new name before the witness can refer to it. Concurrent writes
// after the snapshot are copied verbatim and keep their original sequence.
func (w *wal) rotate(root Digest, h indexHeader, cut int64) error {
	next := w.state
	next.Root, next.Base, next.BaseChain = root, h.Seq, h.Chain
	f, err := w.dir.temp(".rotate-")
	if err != nil {
		return err
	}
	adopted := false
	defer func() {
		if !adopted {
			f.Close()
			w.dir.remove(filepath.Base(f.Name()))
		}
	}()
	if cut < w.end {
		if _, err = io.CopyN(f, io.NewSectionReader(w.file, cut, w.end-cut), w.end-cut); err != nil {
			return err
		}
	}
	if err = w.install(f, next); err != nil {
		return err
	}
	old := w.file
	w.file, w.state, w.end = f, next, w.end-cut
	adopted = true
	if old != nil {
		return old.Close()
	}
	return nil
}

// Publish a fully written generation only after it is durable. This also
// installs a freshly reconstructed recovery log without a second WAL copy.
func (w *wal) install(f *os.File, next witness) error {
	if err := f.Sync(); err != nil {
		return err
	}
	if w.check != nil {
		if err := w.check(); err != nil {
			return err
		}
	}
	if err := w.dir.rename(f, next.name()); err != nil {
		return err
	}
	if err := w.dir.sync(); err != nil {
		return err
	}
	return w.dir.replace(stateFile, checkedRecord(next), w.check)
}

func (w *wal) sync() error {
	if err := w.file.Sync(); err != nil {
		return err
	}
	if w.state.Stable == w.seq {
		return nil
	}
	next := w.state
	next.Stable, next.StableChain = w.seq, w.chain
	if err := w.dir.replace(stateFile, checkedRecord(next), w.check); err != nil {
		return err
	}
	w.state = next
	return nil
}

// Check the length independently. A damaged count in the middle of
// the log must never make a valid suffix look like a torn last payload.
func (w *wal) headerHash(prefix []byte) Digest {
	h := sha256.New()
	h.Write(w.state.ID[:])
	h.Write(order.AppendUint64(nil, w.state.Epoch))
	h.Write(order.AppendUint64(nil, w.state.Size))
	h.Write(w.chain[:])
	h.Write(prefix)
	return Digest(h.Sum(nil))
}

// A walFrame only lives through admission or replay. Its checksum covers the
// exact header and SHA-256 commit trailer, including the original hash chain.
type walFrame struct {
	offset int64
	first  uint64
	data   []byte
	crc    uint32
}

// walPage is a 16-byte value, with a separate uint64 map key and Go map
// overhead. TestWALIndexFootprint measured about 53 B per live entry at
// 4,096 pages on Go 1.27.2 darwin/arm64, including key and map storage.
// A frame covers at most 8,193 pages, leaving a bit for a hole.
// Store frame-relative slots so rotation only has to subtract the WAL cut.
type walPage struct {
	frame int64
	crc   uint32
	slot  uint16
	count uint16
}

const holeBit = 1 << 15

var pageCRC = crc32.MakeTable(crc32.Castagnoli)

func frameCRC(header, trailer []byte) uint32 {
	return crc32.Update(crc32.Checksum(header, pageCRC), pageCRC, trailer)
}

func (f walFrame) location(j int, data []byte) walPage {
	count := uint16(len(f.data) / PageSize)
	if bytes.Equal(data, zeroPage[:]) {
		count |= holeBit
	}
	return walPage{f.offset, crc32.Update(f.crc, pageCRC, data), uint16(j), count}
}

func (d walPage) hole() bool { return d.count&holeBit != 0 }

// read checks the page and both frame boundaries without rereading a whole
// multi-page request for each random lookup. Even tombstones must validate.
// The caller pins the fd with Volume.mu (lookup) or sealMu (publication).
func (d walPage) read(file *os.File, p uint64, dst []byte) error {
	count := d.count &^ holeBit
	if len(dst) != PageSize || d.frame < 0 || d.slot >= count || count > MaxRequest/PageSize+1 || p < uint64(d.slot) {
		return ErrCorrupt
	}
	var header [frameHeader]byte
	var trailer Digest
	if _, err := file.ReadAt(header[:], d.frame); err != nil {
		return err
	}
	if string(header[:4]) != frameMagic || order.Uint64(header[12:]) != p-uint64(d.slot) || order.Uint32(header[20:]) != uint32(count) {
		return ErrCorrupt
	}
	start := d.frame + frameHeader
	if _, err := file.ReadAt(dst, start+int64(d.slot)*PageSize); err != nil {
		return err
	}
	if _, err := file.ReadAt(trailer[:], start+int64(count)*PageSize); err != nil {
		return err
	}
	if crc32.Update(frameCRC(header[:], trailer[:]), pageCRC, dst) != d.crc || d.hole() != bytes.Equal(dst, zeroPage[:]) {
		return ErrCorrupt
	}
	return nil
}

// ErrFenced is returned only before the first WriteAt. A write failure
// may leave a partial frame and must poison the mount.
func (w *wal) append(first uint64, payload []byte) (walFrame, error) {
	if w.seq == ^uint64(0) {
		return walFrame{}, ErrFull
	}
	header, digest := w.frameBytes(first, payload)
	if w.check != nil {
		if err := w.check(); err != nil {
			return walFrame{}, err
		}
	}
	frame := walFrame{w.end, first, payload, frameCRC(header, digest[:])}
	for _, part := range [][]byte{header, payload, digest[:]} {
		if _, err := w.file.WriteAt(part, w.end); err != nil {
			return walFrame{}, err
		}
		w.end += int64(len(part))
	}
	w.seq++
	w.chain = digest
	return frame, nil
}

func (w *wal) frameBytes(first uint64, payload []byte) ([]byte, Digest) {
	header := make([]byte, 0, frameHeader)
	header = append(header, frameMagic...)
	header = order.AppendUint64(header, w.seq+1)
	header = order.AppendUint64(header, first)
	header = order.AppendUint32(header, uint32(len(payload)/PageSize))
	sum := w.headerHash(header)
	header = append(header, sum[:]...)
	h := sha256.New()
	h.Write(header)
	h.Write(payload)
	return header, Digest(h.Sum(nil))
}

func (w *wal) next(remaining int64) (walFrame, error) {
	return w.readFrame(w.file, remaining)
}

// Local and replica replay validate the same sequence, bounds, header and
// commit hash. A replica additionally checks the CRC32C after each frame.
func (w *wal) readFrame(r io.ReaderAt, remaining int64) (walFrame, error) {
	var header [frameHeader]byte
	size := min(int64(frameHeader), remaining)
	if _, err := r.ReadAt(header[:size], w.end); err != nil {
		return walFrame{}, err
	}
	expected := order.AppendUint64([]byte(frameMagic), w.seq+1)
	prefix := min(size, int64(len(expected)))
	if w.seq == ^uint64(0) || !bytes.Equal(header[:prefix], expected[:prefix]) {
		return walFrame{}, ErrCorrupt
	}
	if size < 24 {
		return walFrame{}, io.ErrUnexpectedEOF
	}
	first := order.Uint64(header[12:])
	count := uint64(order.Uint32(header[20:]))
	pages := w.state.Size / PageSize
	sum := w.headerHash(header[:24])
	if count == 0 || count > MaxRequest/PageSize+1 || first >= pages || count > pages-first ||
		!bytes.Equal(sum[:size-24], header[24:size]) {
		return walFrame{}, ErrCorrupt
	}
	n := int64(count) * PageSize
	if remaining < n+frameOverhead {
		return walFrame{}, io.ErrUnexpectedEOF
	}
	body := make([]byte, n+sha256.Size)
	if _, err := r.ReadAt(body, w.end+frameHeader); err != nil {
		return walFrame{}, err
	}
	hash := sha256.New()
	hash.Write(header[:])
	hash.Write(body[:n])
	if !bytes.Equal(hash.Sum(nil), body[n:]) {
		return walFrame{}, ErrCorrupt
	}
	frame := walFrame{w.end, first, body[:n], frameCRC(header[:], body[n:])}
	w.end += n + frameOverhead
	w.seq++
	w.chain = Digest(body[n:])
	return frame, nil
}

func readWitness(dir fileDir) (witness, error) {
	var s witness
	f, err := dir.open(stateFile, os.O_RDONLY)
	if err != nil {
		return s, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(binary.Size(s)+sha256.Size+1)))
	if err != nil {
		return s, err
	}
	if decodeRecord(data, &s) != nil || string(s.Magic[:]) != stateMagic || s.Stable < s.Base ||
		(s.Base == s.Stable && s.BaseChain != s.StableChain) {
		return s, ErrCorrupt
	}
	return s, nil
}

// Replay validates the entire retained chain, even a prefix covered by a CAS
// that succeeded immediately before a crash. Only the suffix overlays Root.
func (v *Volume) replay() error {
	w := &v.log
	s := w.state
	h := v.index.Header
	advanced := s.Root != v.root
	if advanced {
		if h.Parent != s.Root || h.Epoch != s.Epoch || h.Seq < s.Base || (h.Seq == s.Base && h.Chain != s.BaseChain) || h.Seq > s.Stable {
			return ErrConflict
		}
	} else if h.Seq != s.Base || h.Chain != s.BaseChain {
		return ErrCorrupt
	}
	info, err := w.file.Stat()
	if err != nil {
		return err
	}
	w.seq, w.chain = s.Base, s.BaseChain
	var cut int64
	for w.end < info.Size() {
		frame, err := w.next(info.Size() - w.end)
		if err == io.ErrUnexpectedEOF && w.seq >= s.Stable {
			if err = w.file.Truncate(w.end); err != nil {
				return err
			}
			if err = w.file.Sync(); err != nil {
				return err
			}
			break
		}
		if err != nil {
			return fmt.Errorf("bds: WAL offset %d: %w", w.end, err)
		}
		if w.seq == s.Stable && w.chain != s.StableChain {
			return ErrCorrupt
		}
		if w.seq == h.Seq {
			if w.chain != h.Chain {
				return ErrCorrupt
			}
			cut = w.end
		}
		if w.seq > h.Seq {
			if !v.fits(frame.first, len(frame.data)/PageSize) {
				return ErrFull
			}
			v.overlay(frame)
		}
	}
	if w.seq < s.Stable {
		return ErrCorrupt
	}
	if advanced {
		if h.Seq == s.Base {
			return w.checkpoint(v.root, h, 0)
		}
		if err := w.rotate(v.root, h, cut); err != nil {
			return err
		}
		v.rebase(cut)
	}
	return nil
}
