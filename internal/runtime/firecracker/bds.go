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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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

const remoteRequestTimeout = 60 * time.Second
const driveUnavailable = "BDS worker is unavailable"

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
	if r.Sandbox.VolumeID != "" {
		if enabled || !h.Config.remoteEnabled() || !protocol.ValidVolumeID(r.Sandbox.VolumeID) ||
			r.Sandbox.Runtime != "linux-firecracker" || r.Blank || r.Origin != "" || r.CoW != protocol.CoWModeCopy {
			return BDSDrive{}, true, errors.New("invalid remote BDS policy")
		}
		return BDSDrive{Slots: h.Config.BDSSlots, SealOnStop: true}, true, nil
	}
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

// Firecracker resource IDs allow ASCII letters, digits and underscores.
// The private block device path is independent of the API identifier.
const dataDriveID = "bds_data"
const dataDrivePath = "/drives/" + dataDriveID

func (h *Helper) dataCall() bootCall {
	disk, _ := h.Config.rates()
	return bootCall{dataDrivePath, map[string]any{
		"drive_id": dataDriveID, "path_on_host": "/bds-data", "is_root_device": false,
		"is_read_only": false, "cache_type": "Writeback", "rate_limiter": disk.limiter(),
	}}
}

type dataDevice interface {
	Path() string
	Rdev() uint64
	Done() <-chan struct{}
	Flush() error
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
	// VMM exit fences the guest. Flush the pinned host device before
	// disconnecting, then join the server and seal its last WAL frame.
	if err == nil {
		err = dev.Flush()
	}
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
	Bridge string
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
			if r.Sandbox.VolumeID != "" {
				policy = BDSDrive{SealOnStop: true}
			}
			if !policy.SealOnStop || policy.sealBudget() == 0 {
				return errors.New("unexpected BDS publication")
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), policy.sealBudget()+time.Second)
			defer cancel()
			sealing = true
		}
		if ready && (string(raw) == "failed" || string(raw) == "sealing" || string(raw) == "stopped") {
			return errors.New(driveUnavailable)
		}
		if ready && held && bytes.HasPrefix(raw, []byte("ready ")) {
			if _, enabled := h.Config.BDSVolumes[r.Sandbox.ID]; enabled || r.Sandbox.VolumeID != "" {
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
	if r.Sandbox.VolumeID != "" {
		if err = writeDriveMarker(path+".slot", "none"); err != nil {
			return err
		}
	}
	input, err := json.Marshal(driveInput{Bridge: h.bridge, Config: h.Config, ID: r.Sandbox.ID, PID: pid})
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

// Do not advertise a managed drive if the host cannot pin its worker or
// prepare a private rootfs. Attachment rechecks both policy and device.
func (h *Helper) remoteCapable() bool {
	if !h.Config.remoteEnabled() || SecurePath(driveBinary) != nil {
		return false
	}
	if _, err := exec.LookPath("debugfs"); err != nil {
		return false
	}
	binary, err := os.OpenFile(driveBinary, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer binary.Close()
	if runtimeutil.VerifyOpenFile(binary, h.Config.BDSHelperSHA256) != nil {
		return false
	}
	for _, slot := range h.Config.BDSSlots {
		info, err := os.Lstat(fmt.Sprintf("/dev/nbd%d", slot))
		if err == nil && info.Mode()&os.ModeType == os.ModeDevice {
			return true
		}
	}
	return false
}

func validBridge(id string) bool {
	return protocol.ValidID(id) && strings.HasPrefix(id, "bds-") && len(id) == 28
}
func (c HostConfig) remoteEnabled() bool {
	return c.AgentUID >= 100 && c.AgentUID != c.UID && runtimeutil.ValidSHA(c.BDSHelperSHA256) && (bds.KernelConfig{Slots: c.BDSSlots}).Validate() == nil
}

// Defer the workspace mount until the control-authorized bootstrap. Never
// run automatic repair on an unrecognized or first-use remote disk.
func workspaceFstab(raw []byte) ([]byte, error) {
	lines := strings.Split(string(raw), "\n")
	found := false
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if fields[0] == "/dev/vdc" {
			return nil, errors.New("workspace device already assigned")
		}
		if fields[0] != "/dev/vdb" && (len(fields) < 2 || fields[1] != "/workspace") {
			continue
		}
		if found || len(fields) < 3 || fields[0] != "/dev/vdb" || fields[1] != "/workspace" || fields[2] != "ext4" {
			return nil, errors.New("unexpected workspace layout")
		}
		found = true
		lines[i] = "/dev/vdb /workspace ext4 noauto,nodev,nosuid 0 0"
	}
	if !found {
		return nil, errors.New("missing workspace mount")
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func (h *Helper) workspaceTable(ctx context.Context, r fcRecord, rootfs string) (string, error) {
	original, err := h.run(ctx, nil, "debugfs", "-R", "cat /etc/fstab", rootfs)
	if err != nil {
		return "", err
	}
	table, err := workspaceFstab(original)
	if err != nil {
		return "", err
	}
	path := filepath.Join(h.dir(r.Sandbox.ID), "workspace.fstab")
	return path, runtimeutil.AtomicWrite(path, table, 0644)
}

// A remote compute tombstone is independent of publication. Never turn an
// orphaned session into a clean stop or erase its WAL. The caller holds the
// sandbox lock and must have verified VMM exit before entering this path.
func (h *Helper) deleteWithDrive(ctx context.Context, r fcRecord, remove func() error) error {
	if r.Sandbox.VolumeID == "" {
		if err := h.waitDrive(ctx, r, false); err != nil {
			return err
		}
		return remove()
	}
	path := h.dataState(r)
	lock, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		// A launch that never reached startDrive has no worker state.
		for _, suffix := range []string{".result", ".slot"} {
			if _, e := os.Lstat(path + suffix); !errors.Is(e, os.ErrNotExist) {
				return errors.New("missing BDS worker lock")
			}
		}
		return remove()
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	raw, err := os.ReadFile(path + ".result")
	if err != nil {
		return err
	}
	state := string(raw)
	if state == "stopped" {
		return remove()
	}
	policy, _, err := h.drivePolicy(r)
	if err != nil {
		return err
	}
	switch state {
	case "starting", "failed":
	case "sealing":
		info, err := os.Lstat(path + ".result")
		if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) <= policy.sealBudget()+5*time.Second {
			return errors.New("BDS publication may still be active")
		}
	default:
		pid, err := strconv.Atoi(strings.TrimPrefix(state, "ready "))
		if err != nil || pid <= 0 || state != "ready "+strconv.Itoa(pid) {
			return errors.New("BDS worker state does not permit deletion")
		}
	}
	slots := policy.Slots
	var rdev uint64
	data, err := os.ReadFile(path + ".slot")
	switch {
	case errors.Is(err, os.ErrNotExist), err == nil && string(data) == "attaching":
		// A legacy or interrupted attach may own any eligible slot.
	case err != nil:
		return err
	case string(data) == "none":
		if state != "starting" && state != "failed" {
			return bds.ErrRange
		}
		return remove()
	default:
		var n int
		if _, err = fmt.Sscanf(string(data), "%d %d", &n, &rdev); err != nil || rdev == 0 || !slices.Contains(slots, n) || string(data) != fmt.Sprintf("%d %d", n, rdev) {
			return bds.ErrRange
		}
		slots = []int{n}
	}
	guard := h.kernel.idleSlot
	if guard == nil {
		guard = bds.LockIdleKernelSlot
	}
	for _, slot := range slots {
		release, err := guard(slot, rdev)
		if err != nil {
			return err
		}
		defer release.Close()
	}
	return remove()
}

func recordDriveSlot(marker string, dev dataDevice) error {
	n, err := strconv.Atoi(strings.TrimPrefix(dev.Path(), "/dev/nbd"))
	if err != nil || n < 0 || n > 65535 || dev.Path() != fmt.Sprintf("/dev/nbd%d", n) || dev.Rdev() == 0 {
		return bds.ErrRange
	}
	return writeDriveMarker(strings.TrimSuffix(marker, ".result")+".slot", fmt.Sprintf("%d %d", n, dev.Rdev()))
}

func (h *Helper) driveReady(ctx context.Context, r fcRecord) error {
	_, enabled, err := h.drivePolicy(r)
	if err != nil || !enabled {
		return err
	}
	return h.waitDrive(ctx, r, true)
}

// Consume the authenticated bridge's layout once. Retry only the pinned
// identity probe, never a format or a failed mount.
func (h *Helper) mountWorkspace(ctx context.Context, r fcRecord) error {
	path := h.dataState(r) + ".layout"
	var layout workspaceLayout
	if err := runtimeutil.ReadJSON(path, &layout); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if layout.Size == 0 || layout.Size > protocol.MaxVolumeBytes || layout.Size%bds.PageSize != 0 || layout.Initialize && r.Sandbox.VolumeWriterEpoch != 1 {
		return bds.ErrRange
	}
	for {
		if err := h.driveReady(ctx, r); err != nil {
			return err
		}
		id, err := h.ssh(ctx, r, "cat /etc/hybridbox/sandbox-id")
		if err == nil {
			if strings.TrimSpace(string(id)) != r.Sandbox.ID {
				return errors.New("guest identity mismatch")
			}
			_, err = h.ssh(ctx, r, runtimeutil.WorkspaceCommand(layout.Size, layout.Initialize))
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}
