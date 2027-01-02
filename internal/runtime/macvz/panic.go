package macvz

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// A launch or graceful stop can hold the runtime lock for minutes while waiting for guest
// readiness. Release it promptly for a local emergency request.
func (a *Adapter) watchPanic(parent context.Context, id string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if a.checkLocalStop(id, false) != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func (a *Adapter) checkLocalStop(id string, admission bool) error {
	if !protocol.ValidID(id) {
		return errors.New("invalid sandbox ID")
	}
	if admission {
		if _, err := os.Lstat(filepath.Join(a.cfg.StateDir, ".drain")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("local node drained")
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(a.recPath(id)), "panic-stop")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("local panic-stop in effect")
	}
	return nil
}

func (a *Adapter) LocalState(ctx context.Context, id string) (string, error) {
	r, err := a.read(id)
	if err != nil {
		return "", err
	}
	state, err := a.limaState(ctx, r)
	return state.State, err
}

// The VM's reverse tunnels (including the egress proxy) run through Lima's
// SSH-over-vsock endpoint. Force stop disconnects them and the agent closes
// the proxy on tunnel.Done(). Never kill an arbitrary listener by port or
// unlink shared egress sockets belonging to a different VM.
// PanicStopLocked requires the local runtime's exclusive .lock.
func (a *Adapter) PanicStopLocked(ctx context.Context, id string, destroy bool) (string, error) {
	r, err := a.read(id)
	if err != nil {
		return "", err
	}
	if r.Deleted {
		return "deleted", nil
	}
	for _, path := range []string{a.home(), filepath.Join(a.home(), r.Name)} {
		info, err := os.Lstat(path)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !info.IsDir()) {
			return "", errors.New("unsafe Lima instance path")
		}
	}
	state, err := a.limaState(ctx, r)
	if err != nil {
		return "", err
	}
	initialStopped := state.State == "stopped" || state.State == "absent"
	agentLive := false
	if initialStopped {
		agentLive, err = a.hostAgentLive(ctx, r)
		if err != nil {
			return "", err
		}
	}
	force := !initialStopped || agentLive || (r.Allocation != nil && state.State != "absent")
	if force {
		if _, err := a.lima(ctx, "stop", "--force", r.Name); err != nil {
			return "", err
		}
		state, err = a.limaState(ctx, r)
		if err != nil || (state.State != "stopped" && state.State != "absent") {
			return "", errors.New("Lima did not confirm force stop")
		}
		r.Unclean = true
	}
	// A stopped VM's old ephemeral port may belong to someone else.
	// Its private Lima socket remains specific to this instance.
	if force {
		if live, err := a.hostAgentLive(ctx, r); err != nil || live {
			return "", errors.New("cannot confirm Lima host agent disconnected")
		}
		if !initialStopped || agentLive {
			if err := a.confirmDisconnected(ctx, r); err != nil {
				return "", err
			}
		}
	}
	r.Allocation = nil
	if err := a.write(r); err != nil {
		return "", err
	}
	if r.VolumePending {
		if _, err := a.waitStopped(ctx, r); err != nil {
			return "", err
		}
		// A separate panic-stop process can prove isolation without owning
		// the writer. Preserve pending evidence until a clean handoff.
		if r.EphemeralWorkDisk {
			if err := a.closeEphemeral(r); err != nil {
				return "", err
			}
		} else if a.liveDrive(r) {
			if err := a.finishDrive(ctx, &r, false); err != nil && !errors.Is(err, bds.ErrFenced) {
				return "", err
			}
		}
		if r.VolumePending && !r.Unclean {
			r.Unclean = true
			if err := a.write(r); err != nil {
				return "", err
			}
		}
	}
	if destroy {
		if r.Sandbox.VolumeID != "" {
			return "", errors.New("managed workspaces require volume deletion")
		}
		if err := a.destroyWorkspace(ctx, r); err != nil {
			return "", err
		}
		return "workdisk-destroyed", nil
	}
	if !force {
		return state.State, nil
	}
	return "isolated", nil
}

func (a *Adapter) hostAgentLive(ctx context.Context, r record) (bool, error) {
	path := filepath.Join(a.home(), r.Name, "ha.sock")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false, errors.New("unsafe Lima host agent socket")
	}
	conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", path)
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	conn.Close()
	return true, nil
}

func (a *Adapter) confirmDisconnected(ctx context.Context, r record) error {
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("invalid Lima endpoint")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 250 * time.Millisecond}
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", a.endpoint(r).Address)
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil
		}
		if conn != nil {
			_ = conn.Close()
		}
		select {
		case <-ctx.Done():
			return errors.New("cannot confirm Lima tunnel endpoint disconnected")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (a *Adapter) destroyWorkspace(ctx context.Context, r record) error {
	if r.EphemeralWorkDisk || r.Sandbox.WorkDiskPolicy != "" {
		return errors.New("ephemeral workspace requires lease teardown")
	}
	if !protocol.ValidID(r.Sandbox.WorkDiskID) || r.Disk != runtimeutil.ShortID("w", r.diskID()) {
		return errors.New("workspace identity mismatch")
	}
	entries, err := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		other, err := a.read(entry.Name())
		if err != nil || (other.EphemeralWorkDisk && (other.Disk == r.Disk || other.WorkDiskID == r.Sandbox.WorkDiskID)) || (!other.Deleted && other.Name != r.Name && other.Disk == r.Disk) {
			return errors.New("cannot prove exclusive workspace ownership")
		}
	}
	dir := filepath.Join(a.home(), "_disks", r.Disk)
	for _, path := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return errors.New("unsafe workspace path")
		}
	}
	file := filepath.Join(dir, "datadisk")
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
		return errors.New("cannot verify workspace disk")
	}
	if _, err := a.lima(ctx, "disk", "delete", r.Disk); err != nil {
		return err
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("Lima workspace deletion not confirmed")
	}
	return nil
}
