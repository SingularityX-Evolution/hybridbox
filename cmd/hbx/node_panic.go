//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"golang.org/x/sys/unix"
)

type emergencyRuntime interface {
	LocalState(context.Context, string) (string, error)
	PanicStopLocked(context.Context, string, bool) (string, error)
}

type emergencyNode struct {
	root, kind string
	emergencyRuntime
}

type emergencyResult struct {
	ID    string `json:"sandbox_id,omitempty"`
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

type emergencyReceipt struct {
	Command string            `json:"command"`
	Drained bool              `json:"drained"`
	Marker  string            `json:"marker,omitempty"`
	Live    []emergencyResult `json:"live"`
	Success []emergencyResult `json:"success"`
	Failed  []emergencyResult `json:"failed"`
	Skipped []emergencyResult `json:"skipped"`
}

func (a *app) nodeEmergency(ctx context.Context, command string, args []string) error {
	fs := a.flags("node " + command)
	var all, destroy bool
	if command == "panic-stop" {
		fs.BoolVar(&all, "all", false, "force-stop every owned sandbox")
		fs.BoolVar(&destroy, "destroy-workdisk", false, "also delete each confirmed stopped sandbox's workspace")
	}
	state := fs.String("state", "", "Mac node state (default ~/.hbx-node)")
	root := fs.String("runtime-state", "", "Mac agent --runtime-state directory")
	lima := fs.String("lima", "", "Mac agent Lima executable")
	if err := parse(fs, args); err != nil {
		return err
	}
	id := fs.Arg(0)
	if command == "panic-stop" {
		if (all && fs.NArg() != 0) || (!all && (fs.NArg() != 1 || !protocol.ValidID(id))) {
			return errors.New("usage: hbx node panic-stop (<sandbox-id> | --all) [--destroy-workdisk]")
		}
	} else if fs.NArg() != 0 {
		return errors.New("usage: hbx node drain")
	}
	receipt := emergencyReceipt{Command: command, Live: []emergencyResult{}, Success: []emergencyResult{}, Failed: []emergencyResult{}, Skipped: []emergencyResult{}}
	node, err := openEmergencyNode(*state, *root, *lima)
	if err == nil {
		err = node.run(ctx, id, destroy, &receipt)
	}
	if err != nil {
		receipt.Failed = append(receipt.Failed, emergencyResult{Error: err.Error()})
	}
	if err := json.NewEncoder(a.out).Encode(receipt); err != nil {
		return err
	}
	if len(receipt.Failed) > 0 {
		return fmt.Errorf("node %s had %d failures", command, len(receipt.Failed))
	}
	return nil
}

func openEmergencyNode(state, root, lima string) (emergencyNode, error) {
	switch runtime.GOOS {
	case "linux":
		if state != "" || root != "" || lima != "" {
			return emergencyNode{}, errors.New("Linux uses the root-owned host-helper.json paths only")
		}
		h, err := firecracker.LocalHost()
		if err != nil {
			return emergencyNode{}, err
		}
		// exec.LookPath runs before the helper's child environment is set.
		if err := os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
			return emergencyNode{}, err
		}
		return emergencyNode{h.Config.StateDir, "hybridbox/firecracker/v1", h}, nil
	case "darwin":
		if state == "" {
			var err error
			state, err = onboarding.DefaultStateDir()
			if err != nil {
				return emergencyNode{}, err
			}
		}
		state, err := filepath.Abs(state)
		if err != nil {
			return emergencyNode{}, err
		}
		if root == "" {
			root = filepath.Join(state, "runtime")
		}
		root, err = filepath.Abs(filepath.Join(root, "mac"))
		if err != nil {
			return emergencyNode{}, err
		}
		if lima == "" {
			var inst onboarding.Installation
			if err := runtimeutil.ReadJSON(filepath.Join(state, "installation.json"), &inst); err == nil &&
				protocol.ValidID(inst.Version) && inst.ReleaseDir == filepath.Join(state, "releases", inst.Version) {
				lima = filepath.Join(inst.ReleaseDir, "lima", "bin", "limactl")
			}
		}
		return emergencyNode{root, "hybridbox/mac-vz/v1", macvz.New(macvz.Config{StateDir: root, LimaBinary: lima})}, nil
	default:
		return emergencyNode{}, errors.New("unsupported node runtime")
	}
}

func (n emergencyNode) run(ctx context.Context, id string, destroy bool, out *emergencyReceipt) error {
	// Drain may precede the first create. Only initialize an empty runtime
	// under an existing node runtime directory. Never adopt foreign state.
	drain := out.Command == "drain"
	dir, err := os.Lstat(n.root)
	if drain && errors.Is(err, os.ErrNotExist) {
		dir, err = os.Lstat(filepath.Dir(n.root))
	}
	if err != nil || !dir.IsDir() {
		return errors.New("missing or unsafe local runtime directory")
	}
	owner := filepath.Join(n.root, ".sbx-owner")
	if info, err := os.Lstat(owner); !(drain && errors.Is(err, os.ErrNotExist)) && (err != nil || !info.Mode().IsRegular()) {
		return errors.New("missing or unsafe runtime owner marker")
	}
	if err := runtimeutil.InitRoot(n.root, n.kind); err != nil {
		return err
	}
	targets, err := n.publishTargets(ctx, id, drain, out)
	if err != nil {
		return err
	}
	n.actOnTargets(ctx, targets, drain, destroy, out)
	return nil
}

func (n emergencyNode) actOnTargets(ctx context.Context, targets []emergencyTarget, drain, destroy bool, out *emergencyReceipt) {
	for _, target := range targets {
		result := emergencyResult{ID: target.id}
		state, err := n.act(ctx, target.id, drain, destroy && target.markerErr == nil)
		err = errors.Join(err, target.markerErr)
		result.State = state
		switch {
		case err != nil:
			result.Error = err.Error()
			out.Failed = append(out.Failed, result)
		case state == "stopped" || state == "deleted" || state == "absent":
			out.Skipped = append(out.Skipped, result)
		case drain:
			out.Live = append(out.Live, result)
		default:
			out.Success = append(out.Success, result)
		}
	}
}

type emergencyTarget struct {
	id        string
	markerErr error
}

// Serialize the snapshot and all markers with claim, discard and sweep.
// Release the catalog lock before waiting on any individual sandbox.
func (n emergencyNode) publishTargets(ctx context.Context, id string, drain bool, out *emergencyReceipt) ([]emergencyTarget, error) {
	h, linux := n.emergencyRuntime.(*firecracker.Helper)
	if linux {
		wait, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		unlock, err := h.LockCatalog(wait)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	if drain {
		out.Marker = filepath.Join(n.root, ".drain")
		if err := runtimeutil.AtomicWrite(out.Marker, []byte("drain\n"), 0600); err != nil {
			return nil, err
		}
		out.Drained = true
		if err := runtimeutil.SyncDir(n.root); err != nil {
			return nil, err
		}
	}
	instances := filepath.Join(n.root, "instances")
	info, err := os.Lstat(instances)
	if errors.Is(err, os.ErrNotExist) && (id == "" || linux) {
		if id != "" {
			out.Skipped = append(out.Skipped, emergencyResult{ID: id, State: "absent"})
		}
		return nil, nil
	}
	if err != nil || !info.IsDir() {
		return nil, errors.New("missing or unsafe instances directory")
	}
	ids := []string{id}
	if id == "" {
		entries, err := os.ReadDir(instances)
		if err != nil {
			return nil, err
		}
		ids = nil
		for _, entry := range entries {
			ids = append(ids, entry.Name())
		}
	}
	// Publish all stop requests before waiting for a potentially slow
	// launch. The runtime checks these markers even when the agent is offline.
	var targets []emergencyTarget
	for _, target := range ids {
		dir := filepath.Join(instances, target)
		if err := validateTarget(dir, target); err != nil {
			if linux && errors.Is(err, os.ErrNotExist) {
				out.Skipped = append(out.Skipped, emergencyResult{ID: target, State: "absent"})
			} else {
				out.Failed = append(out.Failed, emergencyResult{ID: target, Error: err.Error()})
			}
			continue
		}
		item := emergencyTarget{id: target}
		if !drain {
			// A failed marker must not suppress the kill, but prevents destruction.
			item.markerErr = writePanicMarker(dir)
			if linux && errors.Is(item.markerErr, os.ErrNotExist) {
				out.Skipped = append(out.Skipped, emergencyResult{ID: target, State: "absent"})
				continue
			}
		}
		targets = append(targets, item)
	}
	return targets, nil
}

// Pin the existing directory, never create it. AtomicWrite would mkdir a
// retired instance, leaving a marker-only directory in the runtime catalog.
func writePanicMarker(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err = unix.Fstatat(fd, "record.json", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("unsafe instance record")
	}
	name := "." + protocol.NewID("panic")
	tmp, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(fd, name, 0)
	f := os.NewFile(uintptr(tmp), name)
	_, err = f.WriteString("panic-stop\n")
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return unix.Renameat(fd, name, fd, "panic-stop")
}

func validateTarget(dir, id string) error {
	if !protocol.ValidID(id) {
		return errors.New("invalid instance directory name")
	}
	if info, err := os.Lstat(dir); err != nil {
		return fmt.Errorf("instance directory: %w", err)
	} else if !info.IsDir() {
		return errors.New("missing or unsafe instance directory")
	}
	if info, err := os.Lstat(filepath.Join(dir, "record.json")); err != nil {
		return fmt.Errorf("instance record: %w", err)
	} else if !info.Mode().IsRegular() {
		return errors.New("missing or unsafe instance record")
	}
	return nil
}

func (n emergencyNode) act(ctx context.Context, id string, drain, destroy bool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if drain {
		return n.LocalState(ctx, id)
	}
	// Linux recovery shares the helper's per-sandbox lock. Never wait for
	// it while holding the catalog lock.
	if h, ok := n.emergencyRuntime.(*firecracker.Helper); ok {
		unlock, err := h.LockSandbox(ctx, id)
		if err != nil {
			return "", err
		}
		defer unlock()
		if err := validateTarget(filepath.Join(n.root, "instances", id), id); errors.Is(err, os.ErrNotExist) {
			return "absent", nil
		} else if err != nil {
			return "", err
		}
		return h.PanicStopLocked(ctx, id, destroy)
	}
	// Use the same lock as runtimeutil.Lock with a bounded wait. An
	// interrupted agent must not hang the emergency CLI indefinitely.
	lock, err := os.OpenFile(filepath.Join(n.root, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("waiting for local runtime lock: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err != nil {
		return "", err
	}
	if err := validateTarget(filepath.Join(n.root, "instances", id), id); err != nil {
		return "", err
	}
	return n.PanicStopLocked(ctx, id, destroy)
}
