package macvz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestTargetAdmissionAccountsForConcurrentStartsAndUncertainCreates(t *testing.T) {
	limits := protocol.DefaultNodeLimits()
	base := protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 30 * gib, ManagedDiskBytes: 2 * gib}
	s := protocol.Sandbox{Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
	for _, newCompute := range []bool{false, true} {
		if err := checkAdmission(limits, base, s, newCompute); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*protocol.NodeCapacity){
			"running budget":      func(c *protocol.NodeCapacity) { c.RunningVMs = 2 },
			"unknown reservation": func(c *protocol.NodeCapacity) { c.ReservedVMs = 2 },
			"CPU":                 func(c *protocol.NodeCapacity) { c.ReservedVCPU = 3 },
			"memory":              func(c *protocol.NodeCapacity) { c.AllocatedMemoryMiB = 3072 },
			"retained disk":       func(c *protocol.NodeCapacity) { c.ManagedDiskBytes = 20 * gib },
			"free reserve":        func(c *protocol.NodeCapacity) { c.DiskFreeBytes = 20 * gib },
		} {
			t.Run(name+map[bool]string{false: "/start", true: "/create"}[newCompute], func(t *testing.T) {
				c := base
				change(&c)
				if err := checkAdmission(limits, c, s, newCompute); err == nil {
					t.Fatal("budget bypassed")
				}
			})
		}
	}
	c := base
	c.DiskFreeBytes = 25 * gib
	if err := checkAdmission(limits, c, s, true); err == nil {
		t.Fatal("create crossed free-space reserve")
	}
	if err := checkAdmission(limits, c, s, false); err != nil {
		t.Fatalf("start incorrectly reserved a new disk: %v", err)
	}
}

func TestCapacityNeverBlocksHeartbeatsBehindVMLifecycle(t *testing.T) {
	a := New(Config{StateDir: t.TempDir()})
	unlock, err := a.begin()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	started := time.Now()
	_, err = a.Capacity(context.Background())
	if !errors.Is(err, ErrCapacityBusy) {
		t.Fatalf("got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("capacity blocked behind VM operation")
	}
}

// managedRunner injects interrupted host commands while preserving the fake
// Lima inventory on disk, so each new Adapter reads the same durable records.
type managedRunner struct {
	base         *fakeRunner
	onMutation   func(string) error
	onInventory  func()
	ignoreDelete bool
}

func (f *managedRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	if name == "/usr/sbin/sysctl" {
		return []byte("17179869184"), nil
	}
	if len(args) == 3 && args[1] == "list" && args[2] == "--json" {
		if f.onInventory != nil {
			f.onInventory()
		}
		if f.base.state == "" {
			return nil, nil
		}
		return json.Marshal(map[string]string{"name": runtimeutil.ShortID("s", "sb-one"), "status": f.base.state})
	}
	action := ""
	if name == "/usr/bin/sandbox-exec" && strings.Contains(strings.Join(args, " "), " start ") {
		action = "start"
	}
	if len(args) > 1 && (args[1] == "create" || args[1] == "start" || args[1] == "stop" || args[1] == "delete" || args[1] == "disk") {
		action = args[1]
	}
	if action != "" && f.onMutation != nil {
		if err := f.onMutation(action); err != nil {
			return nil, err
		}
	}
	if action == "delete" && f.ignoreDelete {
		return nil, nil
	}
	return f.base.Run(ctx, env, input, name, args...)
}
func managedFixture(t *testing.T) (*Adapter, *managedRunner, protocol.Sandbox) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("Mac lifecycle requires Darwin capability")
	}
	a, f, s := fixture(t)
	limits := protocol.DefaultNodeLimits()
	limits.MinFreeDiskGiB = 1
	limits.MaxVMs = 1
	a.cfg.NodeLimits = &limits
	r := &managedRunner{base: f}
	a.run = r
	a.cfg.Runner = r
	return a, r, s
}

func TestResizeStoppedPreservesLimaDisksAndRecoversLostResult(t *testing.T) {
	a, runner, original := managedFixture(t)
	ctx := context.Background()
	if _, err := a.Create(ctx, original); err != nil {
		t.Fatal(err)
	}
	target := protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}
	if _, err := a.ResizeStopped(ctx, original, target, false); !errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("running VM allowed resize: %v", err)
	}
	if _, err := a.Stop(ctx, original.ID, false); err != nil {
		t.Fatal(err)
	}
	before, err := a.read(original.ID)
	if err != nil {
		t.Fatal(err)
	}
	system := filepath.Join(a.home(), before.Name, "diffdisk")
	work := filepath.Join(a.home(), "_disks", before.Disk, "datadisk")
	for _, p := range []string{system, work} {
		if err := os.WriteFile(p, []byte(p), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.ResizeStopped(ctx, original, target, true); !errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("recovery-only command changed sizing: %v", err)
	}
	if _, err := a.ResizeStopped(ctx, original, protocol.VMSizing{VCPU: 8, MemoryMiB: 1536}, false); !errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("oversized VM bypassed node policy: %v", err)
	}
	if _, err := a.Start(ctx, original); err != nil {
		t.Fatalf("rejected resize broke original start: %v", err)
	}
	if _, err := a.Stop(ctx, original.ID, false); err != nil {
		t.Fatal(err)
	}
	runner.onMutation = func(action string) error { return fmt.Errorf("unexpected Lima mutation: %s", action) }
	if _, err := a.ResizeStopped(ctx, original, target, false); err != nil {
		t.Fatal(err)
	}
	a = New(a.cfg)
	if _, err := a.ResizeStopped(ctx, original, target, true); err != nil {
		t.Fatalf("restart could not recover committed resize: %v", err)
	}
	for _, p := range []string{system, work} {
		if data, err := os.ReadFile(p); err != nil || string(data) != p {
			t.Fatalf("resize changed a disk: %s, %v", p, err)
		}
	}
	runner.onMutation = nil
	if _, err := a.Start(ctx, original); err == nil {
		t.Fatal("normal start accepted a different sizing from the runtime record")
	}
	original.Resources = target.Apply(original.Resources)
	if _, err := a.Start(ctx, original); err != nil {
		t.Fatal(err)
	}
}
func assertPending(t *testing.T, a *Adapter, s protocol.Sandbox, wantDisk int64) {
	t.Helper()
	r, err := a.read(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Allocation == nil || r.Allocation.DiskBytes != wantDisk {
		t.Fatalf("lost/bloated reservation: %+v", r.Allocation)
	}
	c, err := a.Capacity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.ReservedVMs != 1 || c.RunningVMs != 0 || c.ReservedVCPU != s.Resources.VCPU || c.ReservedMemoryMiB != s.Resources.MemoryMiB || c.ReservedDiskBytes != wantDisk {
		t.Fatalf("pending allocation not retained: %+v", c)
	}
}
func TestManagedWorkspaceCapacityRecovery(t *testing.T) {
	const create = 5*gib + volumeBudget
	for _, tc := range []struct {
		name, status        string
		allocation          int64
		pending             bool
		committed, reserved int64
	}{
		{"failed-restart", "Stopped", volumeBudget, false, 5 * gib, volumeBudget},
		{"running-before-clear", "Running", create, true, create, 0},
		{"partial-create", "Stopped", create, true, 5 * gib, volumeBudget},
		{"transition-without-marker", "Starting", 0, true, create, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, runner, s := managedFixture(t)
			defer a.Close()
			unlock, err := a.begin()
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			s.VolumeID, s.VolumeWriterEpoch = "vol-one", 1
			r := record{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID), Dir: filepath.Dir(a.recPath(s.ID)), VolumePending: tc.pending}
			if tc.allocation != 0 {
				r.Allocation = &allocationReservation{DiskBytes: tc.allocation}
			}
			if err := a.write(r); err != nil {
				t.Fatal(err)
			}
			runner.base.state = tc.status
			system := filepath.Join(a.home(), r.Name, "disk")
			if err := runtimeutil.AtomicWrite(system, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(system, 5*gib); err != nil {
				t.Fatal(err)
			}
			c, err := a.measureCapacity(t.Context(), "", true, make(map[string]int64))
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(system)
			if err != nil {
				t.Fatal(err)
			}
			base := c.ManagedDiskBytes - info.Sys().(*syscall.Stat_t).Blocks*512
			if c.CommittedDiskBytes-base != tc.committed || c.ReservedDiskBytes != tc.reserved {
				t.Fatalf("committed %d, reserved %d", c.CommittedDiskBytes-base, c.ReservedDiskBytes)
			}
			if tc.status == "Stopped" {
				a.cfg.NodeLimits.MaxDiskGiB = 6
				if err := a.reserveAllocationLocked(t.Context(), &r, false); err != nil {
					t.Fatal("retry charged the system disk twice", err)
				}
			}
		})
	}
}

func TestPendingStartReservationSurvivesTimeoutRestartAndPassiveStopped(t *testing.T) {
	a, f, s := managedFixture(t)
	ctx := context.Background()
	if _, err := a.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Stop(ctx, s.ID, false); err != nil {
		t.Fatal(err)
	}
	f.onMutation = func(action string) error {
		if action != "start" {
			return nil
		}
		r, err := a.read(s.ID)
		if err != nil {
			return err
		}
		if r.Allocation == nil || r.Allocation.DiskBytes != gib {
			return errors.New("start reached host before durable reservation")
		}
		return context.DeadlineExceeded
	}
	if _, err := a.Start(ctx, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing injected timeout: %v", err)
	}
	a = New(a.cfg)
	for i := 0; i < 2; i++ {
		st, err := a.Inspect(ctx, s.ID)
		if err != nil || st.State != "stopped" || st.Reason != "AllocationPending" {
			t.Fatalf("pending observation: %+v %v", st, err)
		}
		assertPending(t, a, s, gib)
	}
	other := s
	other.ID = "sb-two"
	other.Name = "two"
	other.WorkDiskID = "disk-two"
	before := len(f.base.calls)
	if _, err := a.Create(ctx, other); err == nil || !strings.Contains(err.Error(), "VM budget") {
		t.Fatalf("pending allocation admitted second VM: %v", err)
	}
	if _, err := os.Stat(a.recPath(other.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected create left resource record", err)
	}
	for _, call := range f.base.calls[before:] {
		if strings.Contains(call, " create ") || strings.Contains(call, " start ") {
			t.Fatal("rejected allocation mutated runtime", call)
		}
	}
	if _, err := a.Start(ctx, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	assertPending(t, a, s, gib)
	f.onMutation = nil
	if st, err := a.Stop(ctx, s.ID, false); err != nil || st.State != "stopped" {
		t.Fatalf("explicit stop: %+v %v", st, err)
	}
	r, err := a.read(s.ID)
	if err != nil || r.Allocation != nil {
		t.Fatal("completed stop kept pending reservation", err)
	}
	c, err := a.Capacity(ctx)
	if err != nil || c.ReservedVMs != 0 || c.RunningVMs != 0 {
		t.Fatalf("released capacity %+v %v", c, err)
	}
}
func TestPendingCreateReservationRecoveredWithoutDoubleCounting(t *testing.T) {
	a, f, s := managedFixture(t)
	ctx := context.Background()
	f.onMutation = func(action string) error {
		r, err := a.read(s.ID)
		if err != nil {
			return err
		}
		if r.Allocation == nil || r.Allocation.DiskBytes != 6*gib {
			return errors.New("create reached host before reservation")
		}
		if action == "start" {
			return context.DeadlineExceeded
		}
		return nil
	}
	if _, err := a.Create(ctx, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing timeout: %v", err)
	}
	a = New(a.cfg)
	assertPending(t, a, s, 6*gib)
	// The delayed host agent becomes running after the client has timed out.
	f.base.state = "Running"
	c, err := a.Capacity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c.RunningVMs != 1 || c.AllocatedVCPU != 2 || c.ReservedVMs != 0 || c.ReservedVCPU != 0 || c.ReservedDiskBytes != 0 {
		t.Fatalf("running VM counted twice: %+v", c)
	}
	f.onMutation = nil
	if st, err := a.Start(ctx, s); err != nil || !st.Ready {
		t.Fatalf("recovery: %+v %v", st, err)
	}
	r, err := a.read(s.ID)
	if err != nil || r.Allocation != nil {
		t.Fatal("confirmed running kept pending marker", err)
	}
}
func TestFailedStopAndUnconfirmedDeleteKeepReservationAndWorkDisk(t *testing.T) {
	a, f, s := managedFixture(t)
	ctx := context.Background()
	f.onMutation = func(action string) error {
		if action == "start" {
			return context.DeadlineExceeded
		}
		return nil
	}
	if _, err := a.Create(ctx, s); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	f.onMutation = func(action string) error {
		if action == "stop" || action == "delete" {
			return context.DeadlineExceeded
		}
		return nil
	}
	if _, err := a.Stop(ctx, s.ID, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	assertPending(t, a, s, 6*gib)
	if err := a.DeleteCompute(ctx, s.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	assertPending(t, a, s, 6*gib)
	f.onMutation = nil
	f.ignoreDelete = true
	if err := a.DeleteCompute(ctx, s.ID); err == nil || !strings.Contains(err.Error(), "requires reconciliation") {
		t.Fatalf("unconfirmed delete released reservation: %v", err)
	}
	assertPending(t, a, s, 6*gib)
	f.ignoreDelete = false
	if err := a.DeleteCompute(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	r, err := a.read(s.ID)
	if err != nil || !r.Deleted || r.Allocation != nil {
		t.Fatalf("delete did not complete: %+v %v", r, err)
	}
	if data, err := os.ReadFile(filepath.Join(a.home(), "_disks", r.Disk, "data")); err != nil || string(data) != "work" {
		t.Fatal("delete changed work disk", err)
	}
}

type cancelDuringWalk struct {
	context.Context
	checks int
}

func (c *cancelDuringWalk) Err() error {
	c.checks++
	if c.checks >= 6 {
		return context.DeadlineExceeded
	}
	return nil
}
func TestCapacityStopsCancelledAccountingAndIncludesInstallationFiles(t *testing.T) {
	a, f, _ := fixture(t)
	r := &managedRunner{base: f}
	a.run = r
	a.cfg.AccountingRoot = filepath.Dir(a.cfg.StateDir)
	for i := 0; i < 12; i++ {
		if err := os.WriteFile(filepath.Join(a.cfg.AccountingRoot, fmt.Sprintf("asset-%02d", i)), bytes.Repeat([]byte{1}, 4096), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := &cancelDuringWalk{Context: context.Background()}
	if _, err := a.Capacity(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("accounting ignored deadline: %v", err)
	}
	c, err := a.Capacity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.ManagedDiskBytes < 12*4096 {
		t.Fatalf("installation assets omitted: %+v", c)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Capacity(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(a.home(), 0700); err != nil {
		t.Fatal(err)
	}
	f.state = "Stopped"
	inventoryContext, stopInventory := context.WithCancel(context.Background())
	defer stopInventory()
	r.onInventory = stopInventory
	if _, err := a.Capacity(inventoryContext); !errors.Is(err, context.Canceled) {
		t.Fatalf("inventory ignored cancellation: %v", err)
	}
}

func TestWP1aMacCapacityAllowsLargerVMWithinNodeLocks(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mac lifecycle requires Darwin")
	}
	a, _, s := fixture(t)
	limits := protocol.DefaultNodeLimits()
	limits.MaxVCPU, limits.MaxMemoryMiB, limits.MaxDiskGiB, limits.MinFreeDiskGiB = 6, 8192, 32, 1
	limits.MaxVCPUPerVM = 4
	a.cfg.NodeLimits = &limits
	s.Resources = protocol.Resources{VCPU: 4, MemoryMiB: 4096, DiskGiB: 12}
	if state, err := a.Create(context.Background(), s); err != nil || !state.Ready {
		t.Fatalf("larger VM did not start: %+v %v", state, err)
	}
	next := s
	next.ID, next.Name, next.WorkDiskID = "sb-next", "next", "disk-next"
	if _, err := a.Create(context.Background(), next); err == nil || !strings.Contains(err.Error(), "vCPU budget") {
		t.Fatalf("aggregate CPU lock bypassed: %v", err)
	}
}

type ledgerInventory []byte

func (inv ledgerInventory) Run(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, error) {
	if strings.Join(args, " ") != "--tty=false list --json" {
		return nil, errors.New("unexpected inventory command")
	}
	return inv, nil
}

func allocated(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Blocks * 512
}

// Use actual shared extents when available. The accounting rules are also
// testable with ordinary files on volumes without clone support.
func ledgerFixture(t *testing.T, clones int, withSparse bool) (*Adapter, []string, string, string) {
	t.Helper()
	a, _, s := fixture(t)
	a.cfg.AccountingRoot = filepath.Dir(a.cfg.StateDir)
	unlock, err := a.begin()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	template := filepath.Join(a.goldenPath("fixture"), "disk")
	data := bytes.Repeat([]byte("root"), 16384)
	if err := runtimeutil.AtomicWrite(template, data, 0600); err != nil {
		t.Fatal(err)
	}
	canClone := runtimeutil.ProbeClone(a.cfg.StateDir) == nil
	var inv bytes.Buffer
	var paths []string
	var raw string
	for i := 0; i < clones || i == clones && withSparse; i++ {
		s.ID = fmt.Sprintf("sb-%d", i)
		s.WorkDiskID = fmt.Sprintf("workspace-%d", i)
		s.Resources.DiskGiB = 10
		r := record{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID), Disk: runtimeutil.ShortID("w", s.WorkDiskID), Dir: filepath.Dir(a.recPath(s.ID)), SourceLabel: "template"}
		if err := json.NewEncoder(&inv).Encode(map[string]string{"name": r.Name, "status": "Stopped"}); err != nil {
			t.Fatal(err)
		}
		work := filepath.Join(a.home(), "_disks", r.Disk, "datadisk")
		if i == clones {
			raw = work
			r.SourceLabel = ""
			r.HostMounts = []hoststorage.Mount{{Dataset: "shared", Target: "/data/shared"}}
			r.Sandbox.Resources.DiskGiB = 18
			if err := runtimeutil.AtomicWrite(raw, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(raw, 18*gib); err != nil {
				t.Fatal(err)
			}
		} else {
			for _, path := range []string{filepath.Join(a.home(), r.Name, "disk"), work} {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if canClone {
					err = runtimeutil.CloneDisk(template, path)
				} else {
					err = os.WriteFile(path, data, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				paths = append(paths, path)
			}
		}
		if err := a.write(r); err != nil {
			t.Fatal(err)
		}
	}
	a.run = ledgerInventory(inv.Bytes())
	return a, paths, template, raw
}

func TestMixedClonesNeverOffsetSparseHostWorkspace(t *testing.T) {
	a, _, _, raw := ledgerFixture(t, 5, true)
	c, err := a.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	private := allocated(t, raw)
	liability := (5*(10+5)+18)*gib - private
	if private <= 0 || private >= 18*gib || c.ReservedDiskBytes != 0 || c.CommittedDiskBytes-c.ManagedDiskBytes != liability {
		t.Fatalf("incorrect mixed ledger, private=%d: %+v", private, c)
	}
	limits := protocol.DefaultNodeLimits()
	limits.MaxDiskGiB = 128
	s := protocol.Sandbox{Resources: protocol.Resources{VCPU: 1, MemoryMiB: 512, DiskGiB: 1}}
	c.DiskFreeBytes = int64(limits.MinFreeDiskGiB)*gib + liability + allocationDiskBytes(s, true)
	if err := checkAdmission(limits, c, s, true); err != nil {
		t.Fatalf("at free floor: %v", err)
	}
	c.DiskFreeBytes--
	if err := checkAdmission(limits, c, s, true); err == nil {
		t.Fatal("shared extents masked a sparse workspace commitment")
	}
}

func TestCloneGrowthChargesTemplateOnce(t *testing.T) {
	a, paths, template, _ := ledgerFixture(t, 4, false)
	before, err := a.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	initial := allocated(t, template)
	for _, path := range append(paths, template) {
		if err := os.WriteFile(path, bytes.Repeat([]byte("growth"), 65536), 0600); err != nil {
			t.Fatal(err)
		}
	}
	growth := allocated(t, template) - initial
	c, err := a.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	base := before.ManagedDiskBytes + growth
	if growth <= 0 || c.ManagedDiskBytes != base || c.CommittedDiskBytes != base+60*gib || c.ReservedDiskBytes != 0 {
		t.Fatalf("clone blocks or reservations counted twice: before=%+v after=%+v", before, c)
	}
	limits := protocol.DefaultNodeLimits()
	limits.MaxDiskGiB = 80
	c.DiskFreeBytes = 160 * gib
	reserve := 20*gib - base
	if err := checkAdmissionBytes(limits, c, protocol.Sandbox{}, reserve); err != nil {
		t.Fatalf("refused exact disk budget: %v", err)
	}
	if err := checkAdmissionBytes(limits, c, protocol.Sandbox{}, reserve+1); err == nil {
		t.Fatal("exceeded disk budget")
	}
	// The last six GiB can still accommodate one VZ machine without
	// evicting a ready blank. Other pending creates occupy the remainder.
	c.ReservedDiskBytes = reserve - 6*gib
	c.TotalVCPU, c.TotalMemoryMiB = 8, 16384
	s := protocol.Sandbox{Runtime: "mac-vz", Environment: protocol.Environment{ID: "dev", Arch: runtime.GOARCH}, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
	readyTestPool(t, a, s, limits, c)
	resume, err := a.pool.Yield(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer resume()
	if a.WarmPoolStatus(t.Context()).Buckets[0].Ready != 1 {
		t.Fatal("clone growth drained the pool")
	}
}

func TestNodeCapacityOverrides(t *testing.T) {
	managed := protocol.DefaultNodeLimits()
	managed.MaxVMs, managed.MaxDiskGiB = 1, 12
	for _, tc := range []struct {
		name      string
		cfg       Config
		vms, disk int
	}{
		{"defaults", Config{}, 2, 20},
		{"count", Config{MaxVMs: 3}, 3, 20},
		{"disk", Config{MaxDiskGiB: 30}, 2, 30},
		{"both", Config{MaxVMs: 6, MaxDiskGiB: 40}, 6, 40},
		{"unlimited", Config{UnlimitedVMs: true}, 1024, 20},
		{"unlimited with disk", Config{UnlimitedVMs: true, MaxDiskGiB: 40}, 1024, 40},
		{"managed", Config{NodeLimits: &managed, UnlimitedVMs: true, MaxDiskGiB: 40}, 1, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Runner, tc.cfg.StateDir = &fakeRunner{}, t.TempDir()
			tc.cfg.VMLimits.MaxDiskGiBPerVM = 4
			a := New(tc.cfg)
			l := a.limits()
			if l.MaxVMs != tc.vms || l.MaxDiskGiB != tc.disk || a.vmLimits().MaxDiskGiBPerVM != 4 {
				t.Fatal(l, a.vmLimits())
			}
			if runtime.GOOS == "darwin" {
				cap := a.Probe(t.Context())
				if cap.ResourceLimits == nil || *cap.ResourceLimits != l {
					t.Fatalf("probe limits differ: %+v", cap)
				}
			}
			s := protocol.Sandbox{Resources: protocol.Resources{VCPU: 1, MemoryMiB: 512, DiskGiB: 1}}
			c := protocol.NodeCapacity{RunningVMs: tc.vms - 1, DiskFreeBytes: 128 * gib,
				CommittedDiskBytes: int64(tc.disk-7) * gib, ReservedDiskBytes: gib}
			if err := checkAdmission(l, c, s, true); err != nil {
				t.Fatalf("at both limits: %v", err)
			}
			c.ReservedVMs++
			if err := checkAdmission(l, c, s, true); err == nil || !strings.Contains(err.Error(), "VM budget") {
				t.Fatalf("VM above limit: %v", err)
			}
			c.ReservedVMs--
			c.ReservedDiskBytes++
			if err := checkAdmission(l, c, s, true); err == nil || !strings.Contains(err.Error(), "managed disk budget") {
				t.Fatalf("one byte above limit: %v", err)
			}
		})
	}
}

func TestExplicitConcurrencyReleasesStoppedSlotButKeepsDisk(t *testing.T) {
	a, runner, first := managedFixture(t)
	a.cfg.NodeLimits = nil
	a.cfg.MaxVMs, a.cfg.MaxDiskGiB = 1, 40
	ctx := t.Context()
	if _, err := a.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.ID, second.Name, second.WorkDiskID = "sb-two", "two", "disk-two"
	if _, err := a.Create(ctx, second); err == nil || !strings.Contains(err.Error(), "VM budget") {
		t.Fatalf("running VM did not consume the slot: %v", err)
	}
	if _, err := a.Stop(ctx, first.ID, false); err != nil {
		t.Fatal(err)
	}
	a.cfg.MaxDiskGiB = 6 // Fits the new VM alone, but the first workspace remains.
	if _, err := a.Create(ctx, second); err == nil || !strings.Contains(err.Error(), "managed disk budget") {
		t.Fatalf("stopped VM disk not charged: %v", err)
	}
	a.cfg.MaxDiskGiB = 40
	admitted := errors.New("reached host allocation")
	runner.onMutation = func(string) error { return admitted }
	if _, err := a.Create(ctx, second); !errors.Is(err, admitted) {
		t.Fatalf("stopped VM still occupied slot: %v", err)
	}
}
