//go:build darwin || linux

package bds

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testEphemeral(t *testing.T) (*Ephemeral, *os.Root) {
	t.Helper()
	dir, err := os.OpenRoot(t.TempDir())
	must(t, err)
	t.Cleanup(func() { dir.Close() })
	e, err := OpenEphemeral(t.Context(), dir, "test", 8<<30)
	must(t, err)
	t.Cleanup(func() { must(t, e.Close()) })
	return e, dir
}

func TestEphemeralAutoSeal(t *testing.T) {
	e, dir := testEphemeral(t)
	ctx := t.Context()
	v := e.v
	store, ok := v.opts.Backend.(*ReferenceBackend)
	if !ok || store.root == nil || store.dir != filepath.Join(dir.Name(), "objects") || v.shipping.done != nil || v.shipping.wake != nil || v.replica != nil || v.opts.DiskCache != nil || !v.opts.AutoSeal {
		t.Fatal("local store or upload policy")
	}
	if _, err := OpenEphemeral(ctx, dir, "other", 1<<30); err == nil {
		t.Fatal("shared directory")
	}
	// Use a low WAL watermark to force repeated online seals at test scale.
	v.opts.MaxWALBytes = 8 << 20
	payload := make([]byte, 4<<20)
	rand.Read(payload)
	for i := range 6 {
		payload[0] = byte(i)
		must(t, v.Write(ctx, uint64(i)<<30, payload, true))
	}
	if v.log.state.Base < 5 || v.root == (Digest{}) || len(v.index.Pages) != 5*len(payload)/PageSize {
		t.Fatal("local checkpoints not installed")
	}
	head, err := store.Current(ctx, "test")
	must(t, err)
	if head.Root != v.root || head.Recovery.Count != 0 {
		t.Fatal("unexpected local head")
	}
	got := make([]byte, len(payload))
	for i := range 6 {
		payload[0] = byte(i)
		must(t, v.Read(ctx, uint64(i)<<30, got))
		if !bytes.Equal(payload, got) {
			t.Fatal("readback", i)
		}
	}
	must(t, v.Trim(ctx, 1<<30, PageSize, true))
	must(t, v.Write(ctx, 7<<30, payload, false))
	must(t, v.Read(ctx, 1<<30, got[:PageSize]))
	if !bytes.Equal(got[:PageSize], zeroPage[:]) {
		t.Fatal("trim lost")
	}
	last := v.root
	must(t, e.Close())
	if v.root != last || v.owner != nil || !errors.Is(v.opts.Fence.CheckWrite(1), ErrFenced) {
		t.Fatal("shutdown published or retained ownership")
	}
	if _, err = e.ListenNBD(ctx); !errors.Is(err, ErrFenced) {
		t.Fatal("closed listener")
	}
}

func TestEphemeralDrainsReadAhead(t *testing.T) {
	e, _ := testEphemeral(t)
	v := e.v
	ctx := t.Context()
	v.opts.MaxWALBytes = 2 << 20
	must(t, v.Write(ctx, 0, bytes.Repeat([]byte{9}, 1<<20), true))
	must(t, v.Write(ctx, 1<<20, bytes.Repeat([]byte{8}, 1<<20), true))
	entered, resume := make(chan struct{}), make(chan struct{})
	v.opts.Backend.(*ReferenceBackend).SetFaults(Faults{Range: func(_ Digest, _ int64, data []byte) ([]byte, error) {
		close(entered)
		<-resume
		return data, nil
	}})
	listener, err := e.ListenNBD(ctx)
	must(t, err)
	peer := listenerPeer(t, listener)
	peer.option(optName, []byte(listener.token))
	peer.read(10)
	cookie := peer.submit(cmdRead, 0, 0, PageSize, nil)
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		close(resume)
		t.Fatal("no readback")
	}
	done := make(chan error, 1)
	go func() { done <- e.Close() }()
	select {
	case <-listener.Done():
	case <-time.After(3 * time.Second):
		close(resume)
		t.Fatal("NBD still running")
	}
	select {
	case <-done:
		close(resume)
		t.Fatal("closed while read-ahead active")
	default:
	}
	if lock, err := lockDirectory(v.opts.Directory, true); err == nil {
		lock.Close()
		close(resume)
		t.Fatal("WAL lock released while read-ahead active")
	}
	close(resume)
	must(t, <-done)
	// Cancellation can deliver one EIO before the socket is closed. A
	// successful read or any reply after that error would violate fencing.
	tail, err := io.ReadAll(io.LimitReader(peer, 17))
	must(t, err)
	if len(tail) != 0 && (len(tail) != 16 || order.Uint32(tail) != replyMagic ||
		order.Uint32(tail[4:]) != nbdEIO || order.Uint64(tail[8:]) != cookie) {
		t.Fatal("unexpected reply after revoke")
	}
}

func TestEphemeralPinnedPaths(t *testing.T) {
	e, dir := testEphemeral(t)
	external := t.TempDir()
	for _, name := range []string{"objects", "wal"} {
		must(t, dir.Rename(name, name+"-pinned"))
		must(t, dir.Symlink(external, name))
	}
	e.v.opts.MaxWALBytes = 2 << 20
	for i := range 3 {
		must(t, e.v.Write(t.Context(), uint64(i)<<20, bytes.Repeat([]byte{byte(i + 1)}, 1<<20), true))
	}
	must(t, e.Close())
	entries, err := os.ReadDir(external)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("wrote through symlink")
	}
}

func TestEphemeralReclaimSupersededSegments(t *testing.T) {
	e, disk := testEphemeral(t)
	ctx, v := t.Context(), e.v
	body := bytes.Repeat([]byte{12}, PageSize*2)
	seal := func() {
		t.Helper()
		_, err := v.Seal(ctx)
		must(t, err)
	}
	// Identical writes in separate seals share one immutable segment.
	for i := range 2 {
		must(t, v.Write(ctx, uint64(i*len(body)), body, true))
		seal()
	}
	old := v.index.Pages[0].Segment
	if n := v.ephemeral.refs[old]; n != 4 {
		t.Fatal("unexpected shared extent count", n)
	}
	waiting, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	v.opts.Backend.(*ReferenceBackend).SetFaults(Faults{Range: func(key Digest, _ int64, data []byte) ([]byte, error) {
		if key == old {
			close(waiting)
			<-release
		}
		return data, nil
	}})
	done := make(chan error, 1)
	got := make([]byte, len(body))
	go func() { done <- v.Read(ctx, 0, got) }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("no outstanding read")
	}
	must(t, v.Trim(ctx, 0, uint64(2*len(body)), true))
	seal()
	path := filepath.Join("objects", objectName(old))
	_, err := disk.Stat(path)
	must(t, err)
	close(release)
	must(t, <-done)
	if !bytes.Equal(got, make([]byte, len(body))) {
		t.Fatal("read from a stale checkpoint")
	}
	for range 5 {
		body[0]++
		must(t, v.Write(ctx, 0, body, true))
		seal()
	}
	if _, err = disk.Stat(path); !errors.Is(err, os.ErrNotExist) || len(v.ephemeral.refs) != 1 {
		t.Fatal("obsolete segments still retained", err)
	}
	files, err := os.ReadDir(filepath.Join(disk.Name(), "objects"))
	must(t, err)
	if len(files) != 3 { // one segment, the latest delta and its local head
		t.Fatal("unbounded checkpoint data", len(files))
	}
	must(t, v.Read(ctx, 0, got))
	if !bytes.Equal(got, body) {
		t.Fatal("current data lost")
	}
}
