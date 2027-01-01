package bds

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestAutoSealAdmission(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	o := options(t, b, 1)
	o.AutoSeal = true
	o.CachePages = 4
	v := mount(t, o)
	data := bytes.Repeat([]byte{9}, 3*PageSize)
	must(t, v.Write(ctx, 0, data, false))
	entered := make(chan struct{})
	release := make(chan struct{})
	b.SetFaults(Faults{BeforeCAS: func() error { close(entered); <-release; return nil }})
	done := make(chan error, 1)
	go func() { done <- v.Write(ctx, 3*PageSize, []byte("next"), true) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("checkpoint missing")
	}
	// Readers may see the old overlay. Neither a flush nor another writer
	// may overtake the blocked write.
	buf := make([]byte, len(data)+4)
	readErr := v.Read(ctx, 0, buf)
	barrier := make(chan error, 1)
	go func() { barrier <- v.Flush() }()
	second := make(chan error, 1)
	go func() { second <- v.Write(ctx, 4*PageSize, []byte("later"), true) }()
	select {
	case <-barrier:
		close(release)
		t.Fatal("flush overtook checkpoint")
	case <-second:
		close(release)
		t.Fatal("second write overtook checkpoint")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	must(t, readErr)
	if !bytes.Equal(buf[:len(data)], data) || !bytes.Equal(buf[len(data):], make([]byte, 4)) {
		t.Fatal("read saw partial write")
	}
	must(t, <-done)
	must(t, <-barrier)
	must(t, <-second)
	b.SetFaults(Faults{})
	if v.index.Header.Seq != 1 || len(v.dirty) != 2 {
		t.Fatal("wrong checkpoint boundary")
	}
	_, err := v.SealAndClose(ctx)
	must(t, err)
	child := mount(t, options(t, b, 2))
	dst := make([]byte, 4*PageSize+5)
	must(t, child.Read(ctx, 0, dst))
	if !bytes.Equal(dst[:len(data)], data) || string(dst[len(data):len(data)+4]) != "next" || string(dst[4*PageSize:]) != "later" {
		t.Fatal("lost admitted write")
	}
}

func TestAutoSealWALAndTrim(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	o := options(t, b, 1)
	o.AutoSeal = true
	o.MaxWALBytes = 4 * (frameOverhead + PageSize)
	v := mount(t, o)
	for i := 1; i <= 10; i++ {
		must(t, v.Write(ctx, 0, []byte{byte(i)}, false))
	}
	if v.index.Header.Seq != 9 || v.log.seq != 10 {
		t.Fatal("WAL threshold ignored")
	}
	must(t, v.Trim(ctx, PageSize, 15*PageSize, true))
	if v.log.seq != 10 || v.log.state.Stable != 10 {
		t.Fatal("sparse discard allocated pages or lost FUA")
	}
	must(t, v.Trim(ctx, 0, PageSize, true))
	seal(t, v)
	cold := mount(t, options(t, b, 2))
	checkData(t, cold, []byte{0})
	if _, ok := cold.index.Pages[0]; !ok {
		t.Fatal("lost discard tombstone")
	}
}

func TestAutoSealFailure(t *testing.T) {
	for _, mode := range []string{"fenced", "ambiguous", "upload"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			b := NewMemoryBackend()
			o := options(t, b, 1)
			o.CachePages = 1
			o.AutoSeal = true
			o.Fence = NewLeaseFence(1, time.Minute)
			v := mount(t, o)
			must(t, v.Write(ctx, 0, []byte("first"), true))
			if mode == "upload" {
				b.SetFaults(Faults{Range: func(_ Digest, _ int64, _ []byte) ([]byte, error) { return nil, os.ErrPermission }})
			} else {
				b.SetFaults(Faults{BeforeCAS: func() error {
					if mode == "fenced" {
						o.Fence.Revoke()
						return ErrFenced
					}
					return ErrConflict
				}})
			}
			err := v.Write(ctx, PageSize, []byte("second"), false)
			if err == nil || v.log.seq != 1 || len(v.dirty) != 1 || v.root != (Digest{}) {
				t.Fatal("failed publication discarded pins or acknowledged write")
			}
			if err = v.Flush(); err == nil {
				t.Fatal("failed mutation hidden from barrier")
			}
			b.SetFaults(Faults{})
			if mode == "upload" {
				must(t, v.Write(ctx, PageSize, []byte("retry"), true))
				checkData(t, v, []byte("first"))
			} else if v.Write(ctx, 0, []byte("bad"), false) == nil {
				t.Fatal("writer survived loss of authority")
			}
		})
	}
}

// A real process exit bypasses all Close functions. Test both a durable
// unsealed suffix and a committed CAS with no local checkpoint yet.
type crashCAS struct{ ObjectBackend }

func (b crashCAS) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, next Digest) error {
	if err := b.ObjectBackend.CompareAndSwapManifest(ctx, id, epoch, parent, next); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

func TestAutoSealProcessExit(t *testing.T) {
	if dir := os.Getenv("HBX_BDS_EXIT_TEST"); dir != "" {
		b, err := NewDirectoryBackend(filepath.Join(dir, "objects"))
		must(t, err)
		o := options(t, b, 1)
		o.Directory = filepath.Join(dir, "wal")
		o.AutoSeal = true
		o.CachePages = 2
		if os.Getenv("HBX_BDS_EXIT_CAS") == "1" {
			o.Backend = crashCAS{b}
		}
		v, err := Open(t.Context(), o)
		must(t, err)
		must(t, v.Write(t.Context(), 0, bytes.Repeat([]byte("x"), 2*PageSize), false))
		must(t, v.Write(t.Context(), 2*PageSize, []byte("tail"), true))
		os.Exit(74)
	}
	for _, cas := range []bool{false, true} {
		dir := t.TempDir()
		must(t, os.Mkdir(filepath.Join(dir, "wal"), 0700))
		exe, err := os.Executable()
		must(t, err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestAutoSealProcessExit$")
		cmd.Env = append(os.Environ(), "HBX_BDS_EXIT_TEST="+dir, "HBX_BDS_EXIT_CAS=0", "TMPDIR="+dir)
		want := 74
		if cas {
			cmd.Env = append(cmd.Env, "HBX_BDS_EXIT_CAS=1")
			want = 73
		}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != want {
			t.Fatalf("exit: %v %s", err, out)
		}
		b, err := NewDirectoryBackend(filepath.Join(dir, "objects"))
		must(t, err)
		o := options(t, b, 1)
		o.Create = false
		o.Directory = filepath.Join(dir, "wal")
		o.AutoSeal = true
		o.CachePages = 2
		v := mount(t, o)
		expected := bytes.Repeat([]byte("x"), 2*PageSize)
		if cas {
			expected = append(expected, make([]byte, 4)...)
		} else {
			expected = append(expected, "tail"...)
		}
		checkData(t, v, expected)
		must(t, v.Write(t.Context(), 3*PageSize, []byte("next"), true))
		_, err = v.SealAndClose(t.Context())
		must(t, err)
		checkData(t, mount(t, options(t, b, 2)), expected)
	}
}

func TestAutoSealListenerSealAndClose(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	o := options(t, b, 1)
	o.AutoSeal = true
	o.CachePages = 4
	o.Fence = NewLeaseFence(1, time.Minute)
	v := mount(t, o)
	l, err := v.ListenNBD(ctx)
	must(t, err)
	defer l.Close()

	p := listenerPeer(t, l)
	p.option(optName, []byte(l.token))
	p.read(10)

	// Cross the AutoSeal threshold over TCP NBD first, verifying online
	// checkpointing works while ListenNBD is actively serving.
	acked := map[int][]byte{}
	var ackMu sync.Mutex
	for i := range 6 {
		payload := bytes.Repeat([]byte{byte(i + 1)}, PageSize)
		p.command(cmdWrite, 0, uint64(i)*PageSize, PageSize, payload, 0)
		acked[i] = payload
	}

	// Stream concurrent TCP NBD writes across another AutoSeal boundary while
	// SealAndClose stops admissions and closes the listener outside locks.
	entered := make(chan struct{})
	var enteredOnce sync.Once
	b.SetFaults(Faults{BeforeCAS: func() error {
		enteredOnce.Do(func() { close(entered) })
		time.Sleep(15 * time.Millisecond)
		return nil
	}})

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 6; i < 16; i++ {
			payload := bytes.Repeat([]byte{byte(i + 1)}, PageSize)
			handle := uint64(100 + i)
			req := make([]byte, 28+len(payload))
			order.PutUint32(req[0:], 0x25609513)
			order.PutUint16(req[4:], 0)
			order.PutUint16(req[6:], cmdWrite)
			order.PutUint64(req[8:], handle)
			order.PutUint64(req[16:], uint64(i)*PageSize)
			order.PutUint32(req[24:], uint32(len(payload)))
			copy(req[28:], payload)
			if _, werr := p.Write(req); werr != nil {
				return
			}
			var hdr [16]byte
			if _, rerr := io.ReadFull(p, hdr[:]); rerr != nil {
				return
			}
			if order.Uint32(hdr[0:]) != 0x67446698 || order.Uint64(hdr[8:]) != handle {
				return
			}
			if order.Uint32(hdr[4:]) != 0 {
				return
			}
			ackMu.Lock()
			acked[i] = payload
			ackMu.Unlock()
		}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("expected concurrent TCP NBD AutoSeal checkpoint")
	}

	sealDone := make(chan error, 1)
	go func() {
		_, serr := v.SealAndClose(ctx)
		sealDone <- serr
	}()

	select {
	case serr := <-sealDone:
		must(t, serr)
	case <-time.After(5 * time.Second):
		t.Fatal("SealAndClose deadlocked with concurrent AutoSeal NBD listener")
	}
	<-writerDone
	b.SetFaults(Faults{})

	cold := mount(t, options(t, b, 2))
	ackMu.Lock()
	defer ackMu.Unlock()
	if len(acked) < 6 {
		t.Fatalf("expected at least 6 acknowledged writes, got %d", len(acked))
	}
	buf := make([]byte, PageSize)
	for idx, want := range acked {
		must(t, cold.Read(ctx, uint64(idx)*PageSize, buf))
		if !bytes.Equal(buf, want) {
			t.Fatalf("cold read mismatch at page %d", idx)
		}
	}
}

func TestAutoSealLargeZeroJournal(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	const twoGiB = 2 << 30
	o := Options{
		Backend:     b,
		VolumeID:    "large-journal-test",
		Directory:   t.TempDir(),
		Create:      true,
		Size:        twoGiB,
		WriterEpoch: 1,
		Fence:       NewLeaseFence(1, 5*time.Minute),
		CachePages:  (128 << 20) / PageSize,
		MaxWALBytes: 256 << 20,
		AutoSeal:    true,
	}
	v := mount(t, o)

	// Simulate >= 2 GiB mkfs.ext4 writing > 16,384 distinct zero pages (e.g.,
	// 80 MiB = 20,480 pages of journal/inode zeroing) plus ext4 metadata.
	const zeroPages = 20480
	const chunkPages = 256 // 1 MiB per NBD write
	zeros := make([]byte, chunkPages*PageSize)
	for page := uint64(0); page < zeroPages; page += chunkPages {
		must(t, v.Write(ctx, (1024+page)*PageSize, zeros, false))
	}

	// Write a second 80 MiB wave (crossing the 128 MiB CachePages soft mark
	// at 96 MiB / 24,576 distinct pages) to force an online AutoSeal checkpoint.
	for page := uint64(0); page < zeroPages; page += chunkPages {
		must(t, v.Write(ctx, (32768+page)*PageSize, zeros, false))
	}

	// Write ext4 superblock magic (0x53ef at offset 1080) and workspace label.
	sb := make([]byte, PageSize)
	binary.LittleEndian.PutUint16(sb[1080:], 0xef53)
	copy(sb[1024+120:], "workspace\x00")
	must(t, v.Write(ctx, 0, sb, true))

	// Write non-zero payload pages past the journal.
	payload := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, PageSize/4)
	must(t, v.Write(ctx, (65536)*PageSize, payload, true))

	if v.root == (Digest{}) {
		t.Fatal("expected online AutoSeal checkpoint during large journal init")
	}

	root, err := v.SealAndClose(ctx)
	must(t, err)
	if root == (Digest{}) {
		t.Fatal("empty sealed root")
	}

	coldOpts := Options{
		Backend:     b,
		VolumeID:    "large-journal-test",
		Directory:   t.TempDir(),
		Size:        twoGiB,
		WriterEpoch: 2,
		Fence:       NewLeaseFence(2, 5*time.Minute),
		CachePages:  (128 << 20) / PageSize,
		MaxWALBytes: 256 << 20,
		AutoSeal:    true,
	}
	cold := mount(t, coldOpts)
	gotSB := make([]byte, PageSize)
	must(t, cold.Read(ctx, 0, gotSB))
	if !bytes.Equal(gotSB, sb) {
		t.Fatal("cold superblock mismatch")
	}
	gotPayload := make([]byte, PageSize)
	must(t, cold.Read(ctx, (65536)*PageSize, gotPayload))
	if !bytes.Equal(gotPayload, payload) {
		t.Fatal("cold payload mismatch")
	}
}

type contextHookBackend struct {
	ObjectBackend
	onPut func(ctx context.Context, key Digest, data []byte) error
	onGet func(ctx context.Context, key Digest, offset, length int64) ([]byte, bool, error)
}

func (b *contextHookBackend) PutImmutable(ctx context.Context, key Digest, data []byte) error {
	if b.onPut != nil {
		if err := b.onPut(ctx, key, data); err != nil {
			return err
		}
	}
	return b.ObjectBackend.PutImmutable(ctx, key, data)
}

func (b *contextHookBackend) GetRange(ctx context.Context, key Digest, offset, length int64) ([]byte, error) {
	if b.onGet != nil {
		if data, handled, err := b.onGet(ctx, key, offset, length); handled {
			return data, err
		}
	}
	return b.ObjectBackend.GetRange(ctx, key, offset, length)
}

func TestAutoSealDrainCancellation(t *testing.T) {
	t.Run("SealAndCloseTimeoutInterruptsBlockedCheckpoint", func(t *testing.T) {
		base := NewMemoryBackend()
		entered := make(chan struct{})
		var once sync.Once
		backend := &contextHookBackend{
			ObjectBackend: base,
			onPut: func(reqCtx context.Context, _ Digest, _ []byte) error {
				once.Do(func() { close(entered) })
				<-reqCtx.Done()
				return reqCtx.Err()
			},
		}
		o := options(t, backend, 1)
		o.AutoSeal = true
		o.CachePages = 4
		o.Fence = NewLeaseFence(1, time.Hour)
		v := mount(t, o)
		// Independent uncancelled parent context; shutdown must interrupt via
		// retireListener without external listener cancellation.
		l, err := v.ListenNBD(context.Background())
		must(t, err)
		t.Cleanup(func() { l.Close() })

		p := listenerPeer(t, l)
		p.option(optName, []byte(l.token))
		p.read(10)

		initial := bytes.Repeat([]byte{0x31}, 3*PageSize)
		p.command(cmdWrite, 0, 0, uint32(len(initial)), initial, 0)

		patch := bytes.Repeat([]byte{0x7a}, 512)
		p.submit(cmdWrite, 0, 0, uint32(len(patch)), patch)

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("checkpoint did not enter PutImmutable")
		}

		sealCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = v.SealAndClose(sealCtx)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected non-nil error from timed-out SealAndClose")
		}
		if elapsed >= 250*time.Millisecond {
			t.Fatalf("SealAndClose took too long to interrupt blocked checkpoint: %v", elapsed)
		}
	})

	t.Run("CloseInterruptsBlockedPartialPageReadback", func(t *testing.T) {
		base := NewMemoryBackend()
		entered := make(chan struct{})
		var once sync.Once
		backend := &contextHookBackend{
			ObjectBackend: base,
			onGet: func(reqCtx context.Context, _ Digest, offset, length int64) ([]byte, bool, error) {
				if offset == segmentHeader && length == 3*PageSize {
					once.Do(func() { close(entered) })
					<-reqCtx.Done()
					return nil, true, reqCtx.Err()
				}
				return nil, false, nil
			},
		}
		o := segmentOptions(t, backend, 1)
		o.AutoSeal = true
		o.CachePages = 4
		o.Fence = NewLeaseFence(1, time.Hour)
		v := mount(t, o)
		l, err := v.ListenNBD(context.Background())
		must(t, err)
		t.Cleanup(func() { l.Close() })

		p := listenerPeer(t, l)
		p.option(optName, []byte(l.token))
		p.read(10)

		initial := bytes.Repeat([]byte{0x42}, 3*PageSize)
		p.command(cmdWrite, 0, 0, uint32(len(initial)), initial, 0)

		patch := bytes.Repeat([]byte{0x8b}, 512)
		p.submit(cmdWrite, 0, 0, uint32(len(patch)), patch)

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("partial-page overwrite did not enter GetRange readback")
		}

		start := time.Now()
		err = v.Close()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("expected nil from Close(), got %v", err)
		}
		if elapsed >= 250*time.Millisecond {
			t.Fatalf("Close() took too long to interrupt blocked partial-page readback: %v", elapsed)
		}
	})

	t.Run("SealAndCloseDrainsAdmittedCheckpointWhenContextAlive", func(t *testing.T) {
		base := NewMemoryBackend()
		entered := make(chan struct{})
		var once sync.Once
		backend := &contextHookBackend{
			ObjectBackend: base,
			onPut: func(reqCtx context.Context, _ Digest, _ []byte) error {
				hit := false
				once.Do(func() {
					hit = true
					close(entered)
				})
				if !hit {
					return nil
				}
				timer := time.NewTimer(20 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil
				case <-reqCtx.Done():
					return reqCtx.Err()
				}
			},
		}
		o := options(t, backend, 1)
		o.AutoSeal = true
		o.CachePages = 4
		o.Fence = NewLeaseFence(1, time.Hour)
		v := mount(t, o)
		l, err := v.ListenNBD(context.Background())
		must(t, err)
		t.Cleanup(func() { l.Close() })

		p := listenerPeer(t, l)
		p.option(optName, []byte(l.token))
		p.read(10)

		initial := bytes.Repeat([]byte{0x55}, 3*PageSize)
		p.command(cmdWrite, 0, 0, uint32(len(initial)), initial, 0)

		patch := bytes.Repeat([]byte{0x9c}, 512)
		p.submit(cmdWrite, 0, 0, uint32(len(patch)), patch)

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("checkpoint did not enter PutImmutable")
		}

		sealCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		root, err := v.SealAndClose(sealCtx)
		must(t, err)
		if root == (Digest{}) {
			t.Fatal("expected non-empty sealed root")
		}

		cold := mount(t, options(t, base, 2))
		got := make([]byte, len(initial))
		must(t, cold.Read(context.Background(), 0, got))
		want := append([]byte(nil), initial...)
		copy(want[:len(patch)], patch)
		if !bytes.Equal(got, want) {
			t.Fatal("cold mount did not observe admitted partial-page overwrite")
		}
	})
}
