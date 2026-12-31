//go:build linux

package bds

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Explicit opt-in only. Run in a private mount namespace with an unused
// operator-selected kernel slot. AttachKernel owns and checks the device
// before mkfs can run. No externally supplied disk path is accepted.
func TestOnlineSealExt4(t *testing.T) {
	raw := os.Getenv("HBX_TEST_BDS_SCRATCH_SLOT")
	if raw == "" {
		t.Skip("requires isolated Linux kernel NBD slot")
	}
	slot, err := strconv.Atoi(raw)
	must(t, err)
	own, err := os.Readlink("/proc/self/ns/mnt")
	must(t, err)
	host, err := os.Readlink("/proc/1/ns/mnt")
	must(t, err)
	if own == host || os.Geteuid() != 0 {
		t.Fatal("require root in a private mount namespace")
	}
	ctx := t.Context()
	backend, err := NewDirectoryBackend(t.TempDir())
	must(t, err)
	o := Options{Backend: backend, VolumeID: "online-test", Directory: t.TempDir(), Create: true, Size: 8 << 30, WriterEpoch: 1, Fence: NewLeaseFence(1, 20*time.Minute), AutoSeal: true, CachePages: (128 << 20) / PageSize, MaxWALBytes: 256 << 20}
	var want []byte
	const size = 384 << 20
	run := func(v *Volume, init bool) {
		t.Helper()
		dir := t.TempDir()
		a, e := AttachKernel(ctx, v, KernelConfig{Slots: []int{slot}})
		must(t, e)
		defer func() { must(t, a.Disconnect()) }()
		if init {
			must(t, exec.CommandContext(ctx, "mkfs.ext4", "-q", a.Path()).Run())
			t.Log("8 GiB mkfs.ext4 passed")
		}
		mode := "nosuid,nodev,noexec"
		if !init {
			mode += ",ro,noload"
		}
		must(t, exec.CommandContext(ctx, "mount", "-t", "ext4", "-o", mode, a.Path(), dir).Run())
		defer func() { must(t, exec.Command("umount", dir).Run()) }()
		name := filepath.Join(dir, "large")
		h := sha256.New()
		if init {
			f, e := os.Create(name)
			must(t, e)
			n, e := io.CopyN(io.MultiWriter(f, h), rand.Reader, size)
			if e == nil {
				e = f.Sync()
			}
			closeErr := f.Close()
			must(t, e)
			must(t, closeErr)
			if n != size {
				t.Fatal("short write")
			}
			want = h.Sum(nil)
			t.Log("384 MiB written and fsynced")
		} else {
			f, e := os.Open(name)
			must(t, e)
			n, e := io.Copy(h, f)
			closeErr := f.Close()
			must(t, e)
			must(t, closeErr)
			if n != size || !bytes.Equal(want, h.Sum(nil)) {
				t.Fatal("cold file mismatch")
			}
		}
	}
	v := mount(t, o)
	run(v, true)
	if v.root == (Digest{}) || len(v.dirty) == 0 {
		t.Fatal("expected active WAL after online checkpoint")
	}
	t.Logf("checkpoint seq=%d, unsealed pages=%d", v.index.Header.Seq, len(v.dirty))
	// No final seal. Reopen only the matching epoch using the old WAL.
	must(t, v.Close())
	o.Create = false
	v = mount(t, o)
	run(v, false)
	t.Log("same-epoch WAL replay checksum matched")
	_, err = v.SealAndClose(ctx)
	must(t, err)
	o.WriterEpoch++
	o.Fence = NewLeaseFence(o.WriterEpoch, 20*time.Minute)
	o.Directory = t.TempDir()
	cold := mount(t, o)
	run(cold, false)
	t.Log("SealAndClose and new-epoch cold checksum matched")
}
