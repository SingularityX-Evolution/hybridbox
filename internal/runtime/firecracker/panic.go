package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// The owner runs hbx directly as root. Do not add destructive operations to
// the agent's sudo-allowed JSON request surface. Recovery needs no image,
// KVM, Jailer binary, control credentials or healthy resource controllers.
func LocalHost() (*Helper, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("local Firecracker recovery requires the Linux host administrator (root)")
	}
	const config = "/etc/hybridbox/host-helper.json"
	if err := SecurePath(config); err != nil {
		return nil, err
	}
	cfg, err := readRecoveryConfig(config)
	if err != nil {
		return nil, err
	}
	if err := SecurePath(cfg.StateDir); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(cfg.Firecracker) || filepath.Clean(cfg.Firecracker) != cfg.Firecracker || cfg.Firecracker == "/" {
		return nil, errors.New("invalid Firecracker executable path")
	}
	if err := cfg.validateHardening(); err != nil {
		return nil, err
	}
	return &Helper{Config: cfg}, nil
}

// Decode only the settings needed for local containment and drive shutdown.
// Emergency recovery must remain available when launch settings are broken.
func readRecoveryConfig(config string) (HostConfig, error) {
	var paths struct {
		SBDVolumes  map[string]SBDDrive `json:"sbd_volumes,omitempty"`
		CgroupV2    CgroupPolicy        `json:"cgroup_v2"`
		StateDir    string              `json:"state_dir"`
		Firecracker string              `json:"firecracker"`
	}
	if err := runtimeutil.ReadJSON(config, &paths); err != nil {
		return HostConfig{}, err
	}
	return HostConfig{StateDir: paths.StateDir, Firecracker: paths.Firecracker, CgroupV2: paths.CgroupV2, SBDVolumes: paths.SBDVolumes}, nil
}

// A launch can hold the runtime lock for minutes while waiting for guest
// readiness. Release it promptly for a local emergency request.
func (h *Helper) watchPanic(parent context.Context, id string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if h.checkLocalStop(id, false) != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func (h *Helper) checkLocalStop(id string, admission bool) error {
	if admission {
		if _, err := os.Lstat(filepath.Join(h.Config.StateDir, ".drain")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("local node drained")
		}
	}
	if _, err := os.Lstat(filepath.Join(h.dir(id), "panic-stop")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("local panic-stop in effect")
	}
	return nil
}

// killMembers processes the full, unordered cgroup snapshot before waiting
// for any one target. The jail PID file is only a supplement (legacy VMs).
// Never let an unreadable hint suppress signaling of a verified member.
func (h *Helper) killMembers(ctx context.Context, r fcRecord, pids []string, supplement bool) (bool, error) {
	var errs []error
	var signaled []*os.File
	seen := make(map[string]bool)
	send := func(value string, hint bool) {
		if seen[value] {
			return
		}
		seen[value] = true
		_, proc, err := h.openVerifiedProcess(r, value)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || (hint && (len(pids) != 0 || errors.Is(err, errForeignPID))) {
				return
			}
			errs = append(errs, fmt.Errorf("refusing unverified VMM pid: %w", err))
			return
		}
		signal := signalJailProcess
		if h.kernel.signal != nil {
			signal = h.kernel.signal
		}
		if err := signal(proc); err != nil {
			proc.Close()
			if !errors.Is(err, syscall.ESRCH) {
				errs = append(errs, fmt.Errorf("signal VMM: %w", err))
			}
			return
		}
		signaled = append(signaled, proc)
	}
	for _, value := range pids {
		send(value, false)
	}
	if supplement {
		if value, err := h.pidFile(r); err == nil {
			send(value, true)
		} else if len(pids) == 0 && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("invalid VMM pid file: %w", err))
		}
	}
	for _, proc := range signaled {
		if err := h.waitForExit(ctx, proc); err != nil {
			errs = append(errs, err)
		}
		proc.Close()
	}
	return len(signaled) > 0, errors.Join(errs...)
}

func (h *Helper) killJail(ctx context.Context, r fcRecord) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	pids, readErr := h.groupPIDs(r)
	live, err := h.killMembers(ctx, r, pids, true)
	if err = errors.Join(readErr, err); err != nil {
		return live, err
	}
	// A process may have forked between the snapshot and SIGKILL.
	// Every new candidate must pass the full descriptor check again.
	for {
		pids, err = h.groupPIDs(r)
		if err != nil || len(pids) == 0 {
			return live, err
		}
		select {
		case <-ctx.Done():
			return live, fmt.Errorf("VM cgroup not empty: %w", ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
		killed, err := h.killMembers(ctx, r, pids, false)
		live = live || killed
		if err != nil {
			return live, err
		}
	}
}

// LocalState avoids guest SSH and Firecracker's API. Even paused and
// not-yet-started VMMs must appear in the owner's live inventory.
func (h *Helper) LocalState(_ context.Context, id string) (string, error) {
	r, err := h.read(id)
	if errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	if r.Deleted {
		return "deleted", nil
	}
	_, err = h.process(r)
	if errors.Is(err, os.ErrNotExist) {
		return "stopped", nil
	}
	if err != nil {
		return "", err
	}
	return "running", nil
}

// PanicStopLocked requires the exclusive lock returned by LockSandbox.
func (h *Helper) PanicStopLocked(ctx context.Context, id string, destroy bool) (string, error) {
	r, err := h.read(id)
	if errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	if r.Deleted {
		return "deleted", nil
	}
	return h.panicStop(ctx, r, destroy)
}

func (h *Helper) panicStop(ctx context.Context, r fcRecord, destroy bool) (string, error) {
	// Host containment must outlive a canceled launch or expired caller.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), localStopBudget)
	defer cancel()
	live, killErr := h.killJail(cleanup, r)
	_, netErr := os.Lstat(filepath.Join(h.dir(r.Sandbox.ID), "network.ready"))
	// Attempt both isolation steps even on ownership or signal errors.
	err := errors.Join(killErr, h.teardownNetwork(cleanup, r), h.removeVsock(r))
	if killErr == nil {
		err = errors.Join(err, h.retireGroup(cleanup, r), h.waitDrive(cleanup, r, false))
	}
	if live {
		r.Unclean = true
		err = errors.Join(err, h.save(r))
	}
	if err != nil {
		return "", err
	}
	if destroy {
		if err := h.destroyWorkspace(r); err != nil {
			return "", err
		}
		return "workdisk-destroyed", nil
	}
	if !live && errors.Is(netErr, os.ErrNotExist) {
		return "stopped", nil
	}
	return "isolated", nil
}

func (h *Helper) waitForExit(ctx context.Context, proc *os.File) error {
	path := filepath.Join(h.procPath(proc), "status")
	for {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) ||
			strings.Contains(string(data), "\nState:\tZ ") || strings.Contains(string(data), "\nState:\tX ") {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (h *Helper) destroyWorkspace(r fcRecord) error {
	if !protocol.ValidID(r.Sandbox.WorkDiskID) {
		return errors.New("invalid workspace ID")
	}
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(h.Config.StateDir, "workdisks", r.Sandbox.WorkDiskID+".ext4")
	link := filepath.Join(h.root(r), "workspace.ext4")
	work, err := os.Lstat(path)
	if err != nil || !work.Mode().IsRegular() {
		return errors.New("cannot verify workspace")
	}
	alias, err := os.Lstat(link)
	if err != nil || !os.SameFile(work, alias) || work.Sys().(*syscall.Stat_t).Nlink != 2 {
		return errors.New("workspace links do not match this sandbox")
	}
	if err = os.Remove(link); err != nil {
		return err
	}
	return os.Remove(path)
}
