package firecracker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestReservationBeforeKeysRejectsConcurrentCreate(t *testing.T) {
	s := approvedSandbox(t)
	limits := protocol.DefaultNodeLimits()
	limits.MaxDiskGiB, limits.MinFreeDiskGiB = 1, 1
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), ImageDir: filepath.Dir(s.Environment.Image), MaxVMs: 4, Limits: &limits, Firecracker: "/bin/firecracker"}}
	// Keep the published record after a failed first launch. Retrying via
	// start must reserve the same capacity before invoking key generation.
	for _, action := range []string{"create", "start"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		entered, release := make(chan struct{}), make(chan struct{})
		h.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			if bin != "ssh-keygen" || filepath.Dir(args[len(args)-1]) != h.dir(s.ID) {
				return nil, errors.New("unexpected command")
			}
			close(entered)
			select {
			case <-release:
				return nil, errors.New("injected key failure")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		q := Request{Action: action, ID: s.ID, Sandbox: s, HelperSHA256: strings.Repeat("a", 64)}
		done := make(chan Response, 1)
		go func() { done <- h.dispatch(ctx, q) }()
		select {
		case <-entered:
		case r := <-done:
			t.Fatal(action, r.Error)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		c, err := h.capacity("")
		if err != nil || c.ReservedVMs != 1 || c.ReservedVCPU != 2 || c.ReservedMemoryMiB != 2048 || c.ReservedDiskBytes != runtimeutil.GiB {
			t.Fatal(action, c, err)
		}
		other := q
		other.Action, other.ID, other.Sandbox.ID, other.Sandbox.WorkDiskID = "create", "s-two", "s-two", "w-two"
		if r := h.dispatch(ctx, other); !strings.Contains(r.Error, "disk budget reached") {
			t.Fatal("second create", r.Error)
		}
		if _, err := os.Lstat(h.dir(other.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("orphan instance", err)
		}
		close(release)
		if r := <-done; !strings.Contains(r.Error, "injected key failure") {
			t.Fatal(r.Error)
		}
		if c, err := h.capacity(""); err != nil || c.ReservedVMs != 0 || c.ReservedDiskBytes != 0 {
			t.Fatal("leaked reservation", c, err)
		}
	}
}

func TestOverlayReservationPublicationAndDiskRecheck(t *testing.T) {
	s := approvedSandbox(t)
	limits := protocol.DefaultNodeLimits()
	limits.MaxDiskGiB, limits.MinFreeDiskGiB = 1, 1
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), ImageDir: filepath.Dir(s.Environment.Image), MaxVMs: 4, Limits: &limits, Firecracker: "/bin/firecracker"}, mode: protocol.CoWModeOverlayRO}
	var lease launchReservation
	defer lease.release()
	if _, err := h.create(t.Context(), s, &lease); err == nil || !strings.Contains(err.Error(), "disk budget reached") {
		t.Fatal("unpublished overlay delta omitted", err)
	}
	if _, err := os.Lstat(h.dir(s.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	limits.MaxDiskGiB = 2
	r, err := h.create(t.Context(), s, &lease)
	if err != nil {
		t.Fatal(err)
	}
	check := func(reserved, committed int64) {
		t.Helper()
		c, err := h.capacity("")
		if err != nil || c.ReservedVMs != 1 || c.ReservedDiskBytes != reserved*runtimeutil.GiB || c.CommittedDiskBytes != committed*runtimeutil.GiB {
			t.Fatal(c, err)
		}
	}
	check(2, 0)
	unlock, err := h.LockCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = h.admit(r)
	unlock()
	if err != nil {
		t.Fatal("charged own reservation", err)
	}
	// Simulate space consumed while waiting for the allocator.
	sparse := func(path string) {
		t.Helper()
		if err := runtimeutil.AtomicWrite(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, runtimeutil.GiB); err != nil {
			t.Fatal(err)
		}
	}
	extra := h.workPath("w-extra")
	sparse(extra)
	if err := h.allocateDisks(t.Context(), r); err == nil || !strings.Contains(err.Error(), "disk budget reached") {
		t.Fatal("allocator did not recheck", err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	work := h.workPath(s.WorkDiskID)
	sparse(work + ".partial")
	check(2, 0)
	if err := os.Rename(work+".partial", work); err != nil {
		t.Fatal(err)
	}
	check(1, 1)
	sparse(filepath.Join(h.root(r), "rootfs-delta.ext4"))
	check(0, 2)
}

func TestReservedDiskFreeFloorAndWarmPoolYield(t *testing.T) {
	j := newJailFixture(t, "")
	j.Config.MaxVMs = 4
	j.r.Blank = true
	j.r.CoW = protocol.CoWModeOverlayRO
	if err := j.save(j.r); err != nil {
		t.Fatal(err)
	}
	var lease launchReservation
	defer lease.release()
	if err := j.reserveLaunch(j.r, &lease); err != nil {
		t.Fatal(err)
	}
	c, err := j.measureCapacity("", true)
	if err != nil || c.ReservedVMs != 0 || c.ReservedDiskBytes != 2*runtimeutil.GiB {
		t.Fatal(c, err)
	}
	s, spec := warmRequest(t)
	limits := protocol.DefaultNodeLimits()
	free := (int64(limits.MinFreeDiskGiB) + 5 + 2) * runtimeutil.GiB
	for _, reserved := range []int64{0, c.ReservedDiskBytes} {
		capacity := protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: free, ReservedDiskBytes: reserved}
		err := checkAdmission(limits, protocol.VMLimits{}, capacity, s.Resources, 2*runtimeutil.GiB)
		if (err != nil) != (reserved > 0) {
			t.Fatal(reserved, err)
		}
		w := &warmHost{afterBoot: func(c *protocol.NodeCapacity) { *c = capacity }}
		a := New(Config{Runner: w, NodeLimits: &limits})
		defer a.Close()
		if err := a.ConfigureWarmPool(t.Context(), []protocol.WarmPoolBucket{spec}, map[string]protocol.Environment{s.Environment.ID: s.Environment}); err != nil {
			t.Fatal(err)
		}
		waitWarmHost(t, func() bool { return a.WarmPoolStatus(t.Context()).Buckets[0].Ready == 1 })
		resume, err := a.pool.Yield(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		defer resume()
		if (w.destroyed.Load() == 1) != (reserved > 0) {
			t.Fatal("wrong yield decision", reserved, w.destroyed.Load())
		}
	}
}
