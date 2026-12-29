package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// BDSDrive is a fixed host policy for an additional local data disk. The
// one-shot host helper cannot own a socket after the start response.
type BDSDrive struct {
	Owner              string `json:"owner"`
	Project            string `json:"project"`
	WorkDiskID         string `json:"work_disk_id"`
	Size               uint64 `json:"size"`
	Slots              []int  `json:"slots"`
	SealOnStop         bool   `json:"seal_on_stop"`
	SealTimeoutSeconds int    `json:"seal_timeout_seconds,omitempty"`
}

const localStopBudget = 15 * time.Second

func (d BDSDrive) sealBudget() time.Duration {
	if d.SealTimeoutSeconds == 0 {
		return 55 * time.Second
	}
	if d.SealTimeoutSeconds < 45 || d.SealTimeoutSeconds > 60 {
		return 0
	}
	return time.Duration(d.SealTimeoutSeconds) * time.Second
}

func (h *Helper) drivePolicy(r fcRecord) (BDSDrive, bool, error) {
	d, enabled := h.Config.BDSVolumes[r.Sandbox.ID]
	if !enabled {
		return d, false, nil
	}
	if d.sealBudget() == 0 || r.Blank || r.Origin != "" ||
		d.Owner == "" || d.Owner != r.Sandbox.Owner || d.Project != r.Sandbox.Project ||
		d.WorkDiskID == "" || d.WorkDiskID != r.Sandbox.WorkDiskID ||
		d.Size == 0 || d.Size%bds.PageSize != 0 || (bds.KernelConfig{Slots: d.Slots}).Validate() != nil {
		return d, true, errors.New("invalid BDS host policy or sandbox binding")
	}
	return d, true, nil
}

func (h *Helper) dataCall() bootCall {
	disk, _ := h.Config.rates()
	return bootCall{"/drives/bds-data", map[string]any{
		"drive_id": "bds-data", "path_on_host": "/bds-data", "is_root_device": false,
		"is_read_only": false, "cache_type": "Writeback", "rate_limiter": disk.limiter(),
	}}
}

type dataDevice interface {
	Path() string
	Rdev() uint64
	Done() <-chan struct{}
	Disconnect() error
}

func matchesNBD(major uint32, locked, observed uint64) bool {
	return major == 43 && locked == observed
}

type dataVolume interface {
	Seal(context.Context) (bds.Digest, error)
	Close() error
}

// The VM must release the block device before kernel teardown. Always
// close the volume, even if setup, disconnect or publication fails.
func runDrive(ctx context.Context, v dataVolume, policy BDSDrive, beginSeal func() error, attach func() (dataDevice, error), serve func(dataDevice) error) (err error) {
	defer func() { err = errors.Join(err, v.Close()) }()
	dev, err := attach()
	if err != nil {
		return err
	}
	err = serve(dev)
	if e := dev.Disconnect(); e != nil {
		return errors.Join(err, e)
	}
	if err == nil && policy.SealOnStop {
		if err = beginSeal(); err != nil {
			return err
		}
		final, cancel := context.WithTimeout(context.WithoutCancel(ctx), policy.sealBudget())
		defer cancel()
		_, err = v.Seal(final)
	}
	return err
}

const driveBinary = "/usr/local/libexec/sbx-firecracker-helper"

type driveInput struct {
	Config HostConfig
	ID     string
	PID    int
}

func (h *Helper) dataState(r fcRecord) string { return filepath.Join(h.dir(r.Sandbox.ID), "bds.state") }

func writeDriveMarker(marker, state string) error {
	if err := runtimeutil.AtomicWrite(marker, []byte(state), 0600); err != nil {
		return err
	}
	return runtimeutil.SyncDir(filepath.Dir(marker))
}

// Only the verified worker may replace a live session's result marker.
func (h *Helper) withDriveOwner(r fcRecord, lock, proc *os.File, serve func(BDSDrive, string) error) (err error) {
	path := h.dataState(r)
	lockInfo, err := lock.Stat()
	if err != nil {
		return err
	}
	stateInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !stateInfo.Mode().IsRegular() || !os.SameFile(lockInfo, stateInfo) {
		return errors.New("BDS session lock mismatch")
	}
	// An independent descriptor must be excluded already. Reassert the
	// exclusive lock on the inherited open file description to prove ownership.
	probe, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	err = syscall.Flock(int(probe.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	probe.Close()
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		return errors.New("missing BDS session lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	policy, enabled, err := h.drivePolicy(r)
	if err != nil || !enabled {
		return bds.ErrRange
	}
	if err = verifyJailProcess(h.procPath(proc), h.root(r), r.Name); err != nil {
		return err
	}
	marker := path + ".result"
	defer func() {
		result := "stopped"
		if err != nil {
			result = "failed"
		}
		err = errors.Join(err, writeDriveMarker(marker, result))
	}()
	return serve(policy, marker)
}

// A descriptor lock spans setup, serving and cleanup. The final state is
// durable before the lock is dropped. A crashed owner leaves evidence.
func (h *Helper) waitDrive(ctx context.Context, r fcRecord, ready bool) error {
	f, err := os.OpenFile(h.dataState(r), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) && !ready {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	// The child writes this marker only after NBD disconnect has succeeded.
	// Grant exactly one fresh publication budget, never a sliding deadline.
	sealing := false
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		held := errors.Is(err, syscall.EWOULDBLOCK)
		if err != nil && !held {
			return err
		}
		raw, e := os.ReadFile(h.dataState(r) + ".result")
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if !ready && held && !sealing && string(raw) == "sealing" {
			policy := h.Config.BDSVolumes[r.Sandbox.ID]
			if !policy.SealOnStop || policy.sealBudget() == 0 {
				return errors.New("unexpected BDS publication")
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), policy.sealBudget()+time.Second)
			defer cancel()
			sealing = true
		}
		if ready && held && bytes.HasPrefix(raw, []byte("ready ")) {
			if _, enabled := h.Config.BDSVolumes[r.Sandbox.ID]; enabled {
				measured, err := os.ReadFile(h.dataState(r) + ".sha256")
				if err != nil || !runtimeutil.ValidSHA(h.Config.BDSHelperSHA256) || string(measured) != h.Config.BDSHelperSHA256 {
					return errors.New("BDS helper digest mismatch")
				}
			}
			pid, e := h.process(r)
			if e != nil || string(raw) != "ready "+strconv.Itoa(pid) {
				return errors.New("BDS owner mismatch")
			}
			return nil
		}
		if !held {
			if !ready && string(raw) == "stopped" {
				return nil
			}
			return errors.New("BDS worker exited without confirming the requested state")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for BDS worker: %w", ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (h *Helper) startDrive(ctx context.Context, r fcRecord) error {
	_, enabled, err := h.drivePolicy(r)
	if !enabled || err != nil {
		return err
	}
	if err = SecurePath(driveBinary); err != nil {
		return err
	}
	binary, err := os.OpenFile(driveBinary, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer binary.Close()
	// Pin the measured executable through exec, including during upgrades.
	if err = runtimeutil.VerifyOpenFile(binary, h.Config.BDSHelperSHA256); err != nil {
		return err
	}
	pid, proc, err := h.ownedProcess(r)
	if err != nil {
		return err
	}
	defer proc.Close()
	path := h.dataState(r)
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if err = writeDriveMarker(path+".sha256", h.Config.BDSHelperSHA256); err != nil {
		return err
	}
	if err = writeDriveMarker(path+".result", "starting"); err != nil {
		return err
	}
	input, err := json.Marshal(driveInput{h.Config, r.Sandbox.ID, pid})
	if err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/fd/5")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = bytes.NewReader(input)
	cmd.ExtraFiles = []*os.File{lock, proc, binary}
	if err = cmd.Start(); err != nil {
		return errors.Join(err, writeDriveMarker(path+".result", "stopped"))
	}
	go func() { _ = cmd.Wait() }()
	// Drop the parent's copy before using the lock as a liveness check.
	lock.Close()
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return h.waitDrive(deadline, r, true)
}
