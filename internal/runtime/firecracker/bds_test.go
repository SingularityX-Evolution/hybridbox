package firecracker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type driveRecorder struct {
	fail  string
	steps []string
}

func (r *driveRecorder) record(step string) error {
	r.steps = append(r.steps, step)
	if step == r.fail {
		return errors.New("injected drive failure")
	}
	return nil
}
func (r *driveRecorder) Rdev() uint64          { return 43<<8 | 1 }
func (r *driveRecorder) Path() string          { return "/dev/nbd1" }
func (r *driveRecorder) Done() <-chan struct{} { return nil }
func (r *driveRecorder) Flush() error          { return r.record("flush") }
func (r *driveRecorder) Disconnect() error     { return r.record("disconnect") }
func (r *driveRecorder) Close() error          { return r.record("close") }
func (r *driveRecorder) Seal(context.Context) (bds.Digest, error) {
	return bds.Digest{}, r.record("seal")
}

func TestBDSDriveLifecycle(t *testing.T) {
	for _, tc := range []struct {
		fail string
		seal bool
		want []string
	}{
		{"", true, []string{"attach", "serve", "flush", "disconnect", "seal", "close"}},
		{"", false, []string{"attach", "serve", "flush", "disconnect", "close"}},
		{"attach", true, []string{"attach", "close"}},
		{"serve", true, []string{"attach", "serve", "disconnect", "close"}},
		{"flush", true, []string{"attach", "serve", "flush", "disconnect", "close"}},
		{"disconnect", true, []string{"attach", "serve", "flush", "disconnect", "close"}},
		{"seal", true, []string{"attach", "serve", "flush", "disconnect", "seal", "close"}},
	} {
		r := &driveRecorder{fail: tc.fail}
		err := runDrive(t.Context(), r, BDSDrive{SealOnStop: tc.seal}, func() error { return nil }, func() (dataDevice, error) { return r, r.record("attach") }, func(dataDevice) error { return r.record("serve") })
		if (tc.fail != "") != (err != nil) || !slices.Equal(tc.want, r.steps) {
			t.Fatal(tc.fail, err, r.steps)
		}
	}
}

func TestBDSWriteback(t *testing.T) {
	h := Helper{}
	var r fcRecord
	r.Sandbox.ID, r.Sandbox.WorkDiskID, r.Sandbox.Owner = "sandbox", "work", "owner"
	original := h.bootCalls(r)
	if err := h.startDrive(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	for _, c := range original {
		switch c.path {
		case "/drives/workspace", "/drives/rootfs":
			if c.body["cache_type"] != nil || c.body["path_on_host"] != c.path[len("/drives"):]+".ext4" {
				t.Fatal(c)
			}
		case "/drives/bds_data":
			t.Fatal("default drive set changed")
		}
	}
	h.Config.BDSVolumes = map[string]BDSDrive{"sandbox": {Size: 4096, WorkDiskID: "work", Owner: "owner", Slots: []int{1}}}
	if _, enabled, err := h.drivePolicy(r); err != nil || !enabled {
		t.Fatal(err)
	}
	c := h.dataCall()
	if !reflect.DeepEqual(original, h.bootCalls(r)) || c.path != "/drives/bds_data" || c.body["drive_id"] != "bds_data" || c.body["cache_type"] != "Writeback" || c.body["is_root_device"] != false || c.body["is_read_only"] != false || c.body["path_on_host"] != "/bds-data" || c.body["rate_limiter"] == nil {
		t.Fatal(c)
	}
	policy := h.Config.BDSVolumes["sandbox"]
	for _, n := range []int{-1, 65536} {
		policy.Slots = []int{1, n}
		h.Config.BDSVolumes["sandbox"] = policy
		if _, _, err := h.drivePolicy(r); err == nil {
			t.Fatal("accepted invalid slot", n)
		}
	}
	policy.Slots = []int{1}
	h.Config.BDSVolumes["sandbox"] = policy
	r.Sandbox.Owner = "other"
	if _, _, err := h.drivePolicy(r); err == nil {
		t.Fatal("cross-owner binding")
	}
}

func TestBDSWorkerMarker(t *testing.T) {
	j := newJailFixture(t, "41")
	path := j.dataState(j.r)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".result", []byte("ready 41"), 0600); err != nil {
		t.Fatal(err)
	}
	j.Config.BDSVolumes = map[string]BDSDrive{j.r.Sandbox.ID: {}}
	j.Config.BDSHelperSHA256 = ImageDigest([]byte("pinned helper"))
	if err = j.waitDrive(t.Context(), j.r, true); err == nil {
		t.Fatal("accepted missing helper digest")
	}
	if err = writeDriveMarker(path+".sha256", ImageDigest([]byte("old helper"))); err != nil {
		t.Fatal(err)
	}
	if err = j.waitDrive(t.Context(), j.r, true); err == nil {
		t.Fatal("accepted stale helper digest")
	}
	if err = writeDriveMarker(path+".sha256", j.Config.BDSHelperSHA256); err != nil {
		t.Fatal(err)
	}
	if err = j.waitDrive(t.Context(), j.r, true); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if j.waitDrive(t.Context(), j.r, true) == nil || j.waitDrive(t.Context(), j.r, false) == nil {
		t.Fatal("unconfirmed worker exit")
	}
	if err = os.WriteFile(path+".result", []byte("stopped"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = j.waitDrive(t.Context(), j.r, false); err != nil {
		t.Fatal(err)
	}
}

func TestBDSLockedDevice(t *testing.T) {
	locked := (&driveRecorder{}).Rdev()
	if !matchesNBD(43, locked, locked) || matchesNBD(43, locked, locked+1) || matchesNBD(8, 8<<8, 8<<8) {
		t.Fatal("device must match the locked NBD major and minor")
	}
}

func TestBDSWorkerOwnership(t *testing.T) {
	j := newJailFixture(t, "41")
	j.r.Sandbox.Owner, j.r.Sandbox.WorkDiskID = "owner", "work"
	j.Config.BDSVolumes = map[string]BDSDrive{j.r.Sandbox.ID: {
		Size: 4096, Slots: []int{1}, Owner: "owner", Project: j.r.Sandbox.Project, WorkDiskID: "work",
	}}
	path := j.dataState(j.r)
	marker := path + ".result"
	lock, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	open := func(name string) *os.File {
		t.Helper()
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	proc := open(filepath.Join(j.kernel.proc, "41"))
	if err = writeDriveMarker(marker, "ready 41"); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		b, err := os.ReadFile(marker)
		if err != nil || string(b) != want {
			t.Fatal(string(b), err)
		}
	}
	reject := func(r fcRecord, fd, vmm *os.File) {
		t.Helper()
		err := j.withDriveOwner(r, fd, vmm, func(BDSDrive, string) error {
			t.Fatal("unverified worker started")
			return nil
		})
		if err == nil {
			t.Fatal("unverified worker accepted")
		}
		check("ready 41")
	}
	reject(j.r, lock, proc) // correct inode without a lock
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	reject(j.r, open(marker), proc)
	reject(j.r, open(path), proc) // same inode, different open file description
	reject(j.r, lock, open(filepath.Join(j.kernel.proc, "77")))
	other := j.r
	other.Sandbox.Owner = "other"
	reject(other, lock, proc)
	for _, tc := range []struct {
		failure error
		want    string
	}{
		{nil, "stopped"}, {bds.ErrBusy, "failed"},
	} {
		err = j.withDriveOwner(j.r, lock, proc, func(_ BDSDrive, name string) error {
			if name != marker {
				t.Fatal("wrong marker")
			}
			return tc.failure
		})
		if !errors.Is(err, tc.failure) {
			t.Fatal(err)
		}
		check(tc.want)
	}
}

type timedSeal struct{ *driveRecorder }

func (r timedSeal) Seal(ctx context.Context) (bds.Digest, error) {
	time.Sleep(40 * time.Second)
	return bds.Digest{}, ctx.Err()
}

func TestBDSSealBudget(t *testing.T) {
	for _, n := range []int{-1, 1, 44, 61, 1000} {
		if (BDSDrive{SealTimeoutSeconds: n}).sealBudget() != 0 {
			t.Fatal(n)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		local, cancel := context.WithTimeout(t.Context(), localStopBudget)
		defer cancel()
		v := timedSeal{&driveRecorder{}}
		d := BDSDrive{SealOnStop: true, SealTimeoutSeconds: 45}
		err := runDrive(local, v, d, func() error { return v.record("sealing") }, func() (dataDevice, error) { return v, nil }, func(dataDevice) error { return nil })
		if err != nil || local.Err() == nil || !slices.Equal(v.steps, []string{"flush", "disconnect", "sealing", "close"}) {
			t.Fatal(err, v.steps)
		}
	})
}

func TestBDSPanicStopWaitsForSealedWorkspace(t *testing.T) {
	for _, mode := range []string{"release", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			h, r, _ := panicFixture(t)
			id := r.Sandbox.ID
			config := filepath.Join(h.Config.StateDir, "host-helper.json")
			// Use the host wire names so the recovery reader cannot silently
			// diverge from the launch policy.
			err := runtimeutil.AtomicJSON(config, map[string]any{
				"state_dir": h.Config.StateDir, "firecracker": h.Config.Firecracker,
				"bds_volumes": map[string]any{id: map[string]any{"seal_on_stop": true, "seal_timeout_seconds": 45}},
			})
			if err != nil {
				t.Fatal(err)
			}
			h.Config, err = readRecoveryConfig(config)
			if err != nil {
				t.Fatal(err)
			}
			work := filepath.Join(h.Config.StateDir, "workdisks", r.Sandbox.WorkDiskID+".ext4")
			if err := runtimeutil.AtomicWrite(work, []byte("data"), 0600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(h.root(r), "workspace.ext4")
			if err := os.Link(work, link); err != nil {
				t.Fatal(err)
			}
			lock, err := os.Create(h.dataState(r))
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			marker := h.dataState(r) + ".result"
			if err = writeDriveMarker(marker, "sealing"); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				if mode == "timeout" {
					_, err := h.PanicStopLocked(t.Context(), id, true)
					if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 46*time.Second {
						t.Fatal(err, time.Since(start))
					}
					if _, err = os.Stat(work); err != nil {
						t.Fatal(err)
					}
					return
				}
				// Outlive both local cleanup and the 45-second seal budget.
				// A stopped marker alone is insufficient while the lock is held.
				go func() {
					time.Sleep(45 * time.Second)
					if err := writeDriveMarker(marker, "stopped"); err != nil {
						t.Error(err)
					}
					time.Sleep(500 * time.Millisecond)
					if _, err := os.Stat(work); err != nil {
						t.Error(err)
					}
					if err := lock.Close(); err != nil {
						t.Error(err)
					}
				}()
				state, err := h.PanicStopLocked(t.Context(), id, true)
				if err != nil || state != "workdisk-destroyed" || time.Since(start) < 45500*time.Millisecond {
					t.Fatal(state, err, time.Since(start))
				}
				for _, p := range []string{work, link} {
					if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("workspace survived", p, err)
					}
				}
			})
		})
	}
}

func TestRemoteWorkerReadinessAndRetirement(t *testing.T) {
	if remoteRequestTimeout != 60*time.Second {
		t.Fatal(remoteRequestTimeout)
	}
	for _, tc := range []struct {
		name, marker, members string
		held, busy, allow     bool
	}{
		{"dead", "ready 41", "", false, false, true},
		{"failed", "failed", "", false, false, true},
		{"starting", "starting", "", false, false, true},
		{"starting-busy", "starting", "", false, true, false},
		{"sealing", "sealing", "", false, false, false},
		{"expired", "sealing", "", false, false, true},
		{"expired-locked", "sealing", "", true, false, false},
		{"expired-busy", "sealing", "", false, true, false},
		{"publishing", "sealing", "", true, false, false},
		{"locked", "failed", "", true, false, false},
		{"active", "ready 41", "", false, true, false},
		{"live", "failed", "41", false, false, false},
		{"malformed", "ready -1", "", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJailFixture(t, tc.members)
			j.r.CoW = protocol.CoWModeCopy
			j.r.Sandbox.VolumeID = "vol-test"
			j.r.Sandbox.Runtime = "linux-firecracker"
			j.Config.AgentUID = 990
			j.Config.BDSHelperSHA256 = ImageDigest([]byte("worker"))
			j.Config.BDSSlots = []int{1, 2}
			path := j.dataState(j.r)
			lock, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if tc.held {
				if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			dev := &driveRecorder{}
			if err = recordDriveSlot(path+".result", dev); err != nil {
				t.Fatal(err)
			}
			if err = writeDriveMarker(path+".result", tc.marker); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(tc.name, "expired") {
				past := time.Now().Add(-((BDSDrive{}).sealBudget() + 6*time.Second))
				if err = os.Chtimes(path+".result", past, past); err != nil {
					t.Fatal(err)
				}
			}
			if err = j.driveReady(t.Context(), j.r); err == nil {
				t.Fatal("unexpected readiness")
			}
			if tc.members != "" {
				j.serveAPI(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, `{"state":"Running"}`)
				}))
				status, err := j.inspect(t.Context(), j.r)
				if err != nil || status.Ready || status.BootID != "" || status.Reason != driveUnavailable {
					t.Fatalf("failed worker status=%+v err=%v", status, err)
				}
			}
			checked := false
			j.kernel.idleSlot = func(slot int, rdev uint64) (io.Closer, error) {
				if slot != 1 || rdev != dev.Rdev() {
					t.Fatal(slot, rdev)
				}
				checked = true
				if tc.busy {
					return nil, bds.ErrBusy
				}
				return io.NopCloser(strings.NewReader("")), nil
			}
			if err = j.delete(t.Context(), j.r); (err == nil) != tc.allow || checked != (tc.allow || tc.busy) {
				t.Fatalf("checked=%v err=%v", checked, err)
			}
			if raw, err := os.ReadFile(path + ".result"); err != nil || string(raw) != tc.marker {
				t.Fatal("changed publication evidence")
			}
		})
	}
}

func TestPreAttachFailureIgnoresOtherSlots(t *testing.T) {
	j := newJailFixture(t, "")
	j.r.CoW = protocol.CoWModeCopy
	j.r.Sandbox.VolumeID = "vol-test"
	j.r.Sandbox.Runtime = "linux-firecracker"
	j.Config.AgentUID = 990
	j.Config.BDSHelperSHA256 = ImageDigest([]byte("worker"))
	j.Config.BDSSlots = []int{1, 2}
	path := j.dataState(j.r)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeDriveMarker(path+".result", "failed"); err != nil {
		t.Fatal(err)
	}
	checks := 0
	j.kernel.idleSlot = func(int, uint64) (io.Closer, error) { checks++; return nil, bds.ErrBusy }
	for _, slot := range []string{"attaching", "none"} {
		if err := writeDriveMarker(path+".slot", slot); err != nil {
			t.Fatal(err)
		}
		err := j.delete(t.Context(), j.r)
		if checks != 1 || (err == nil) != (slot == "none") {
			t.Fatal(slot, checks, err)
		}
	}
}

func TestActiveBridgeBlocksDelete(t *testing.T) {
	a := &Adapter{}
	release, err := a.reserveDrive("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteCompute(t.Context(), "box"); err == nil {
		t.Fatal("deleted during active bridge")
	}
	other, err := a.reserveDrive("other")
	if err != nil {
		t.Fatal(err)
	}
	other()
	release()
	done, err := a.reserveDrive("box")
	if err != nil {
		t.Fatal(err)
	}
	done()
}
