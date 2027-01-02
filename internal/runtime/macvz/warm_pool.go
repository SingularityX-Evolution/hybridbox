package macvz

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

var _ protocol.WarmPoolRuntime = (*Adapter)(nil)

// Run only after limactl start and helper installation succeed. The next
// inspect reconnects with the sole remaining key before the pool sees a VM.
const finishBlankCommand = `set -eu
test ! -e /etc/hybridbox/sandbox-id
test ! -e /run/hybridbox-blank
test ! -e /run/hybridbox-blank.consumed
mountpoint -q /workspace
umask 077
key=$(mktemp /home/sbx/.ssh/.blank.XXXXXXXX)
trap 'rm -f "$key"' EXIT
cat > "$key"
test -s "$key"
mv -f "$key" /home/sbx/.ssh/authorized_keys
sudo -n touch /run/hybridbox-blank`

func (a *Adapter) finishBlank(ctx context.Context, r record) error {
	pub, err := os.ReadFile(filepath.Join(r.Dir, "user_key.pub"))
	key := runtimeutil.WarmKey(string(pub))
	if err != nil || key == "" || !r.Blank || r.Origin != "" {
		return errors.New("invalid blank management key or binding")
	}
	if _, err = a.ssh(ctx, r, []byte(key+"\n"), finishBlankCommand); err != nil {
		return fmt.Errorf("finalize blank identity: %w", err)
	}
	// A persistent bootstrap connection must not survive into a claim.
	socket := filepath.Join(a.home(), r.Name, "ssh.sock")
	if _, err = os.Lstat(socket); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = a.run.Run(ctx, nil, nil, "ssh", "-F", "/dev/null", "-S", socket, "-O", "exit", "sbx@127.0.0.1")
	return err
}

func (a *Adapter) WarmPoolStatus(context.Context) protocol.WarmPoolStatus { return a.pool.Status() }
func (a *Adapter) Close() error {
	err := a.pool.Close()
	a.drives.Range(func(key, value any) bool {
		d := value.(*managedDrive)
		if d.local != nil {
			err = errors.Join(err, a.closeLocalDrive(key, d))
		} else if a.drives.CompareAndDelete(key, value) {
			d.listener.Close()
			err = errors.Join(err, d.session.Close())
		}
		return true
	})
	return err
}
func (a *Adapter) ClaimWarmVM(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, bool, error) {
	if s.WorkDiskPolicy != "" || s.VolumeID != "" || s.HasLocality() {
		return protocol.RuntimeState{}, false, nil
	}
	return a.pool.Claim(ctx, s)
}
func (a *Adapter) ConfigureWarmPool(ctx context.Context, specs []protocol.WarmPoolBucket, recipes map[string]protocol.Environment) error {
	limits := a.limits()
	limits.VMLimits = a.vmLimits()
	return a.pool.Configure(ctx, specs, recipes, warmpool.Backend{Runtime: "mac-vz", Limits: limits, Capacity: func(ctx context.Context) (protocol.NodeCapacity, error) { return a.capacity(ctx, false) }, Recover: a.sweepBlanks,
		WorkspaceExists: a.workspaceExists,
		Boot: func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
			if err := a.ensureGolden(ctx, s); err != nil {
				return protocol.RuntimeState{}, err
			}
			return a.create(ctx, s, true, false)
		}, Claim: a.claim, Destroy: a.discard})
}
func (r record) machineID() string {
	if r.Origin != "" {
		return r.Origin
	}
	return r.Sandbox.ID
}
func (r record) diskID() string {
	if r.DiskOrigin != "" {
		return r.DiskOrigin
	}
	if r.Origin != "" {
		return r.Origin
	}
	return r.Sandbox.WorkDiskID
}

func (a *Adapter) workspaceExists(ctx context.Context, id string) (bool, error) {
	unlock, err := a.begin()
	if err != nil {
		return false, err
	}
	defer unlock()
	return a.workspaceExistsLocked(ctx, id)
}

func (a *Adapter) workspaceExistsLocked(ctx context.Context, id string) (bool, error) {
	disk := runtimeutil.ShortID("w", id)
	if _, err := os.Lstat(filepath.Join(a.home(), "_disks", disk)); !errors.Is(err, os.ErrNotExist) {
		return err == nil, err
	}
	entries, err := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		r, err := a.read(entry.Name())
		if err != nil {
			return false, err
		}
		if r.Sandbox.WorkDiskID == id || r.Disk == disk {
			return true, nil
		}
	}
	return false, nil
}

func (a *Adapter) discard(ctx context.Context, s protocol.Sandbox) error {
	unlock, err := a.begin()
	if err != nil {
		return err
	}
	defer unlock()
	return a.discardLocked(ctx, s)
}
func (a *Adapter) discardLocked(ctx context.Context, s protocol.Sandbox) error {
	r, err := a.read(s.ID)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !r.Blank || r.Origin != "" || !runtimeutil.SameMachine(s, r.Sandbox) {
		return errors.New("refusing to discard assigned machine")
	}
	if _, err = a.PanicStopLocked(ctx, s.ID, false); err != nil {
		return err
	}
	state, err := a.limaState(ctx, r)
	if err != nil {
		return err
	}
	if state.State == "stopped" {
		if _, err = a.lima(ctx, "delete", r.Name); err != nil {
			return err
		}
		state, err = a.limaState(ctx, r)
	}
	if err != nil || state.State != "absent" {
		return errors.New("blank deletion not verified")
	}
	disk := filepath.Join(a.home(), "_disks", r.Disk)
	if _, err = os.Lstat(disk); err == nil {
		if _, err = os.Lstat(filepath.Join(disk, "datadisk")); r.ClonePending && errors.Is(err, os.ErrNotExist) {
			if err = os.Remove(disk); err != nil {
				return err
			}
		} else if err = a.destroyWorkspace(ctx, r); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(r.Dir)
}

func (a *Adapter) claim(ctx context.Context, vm warmpool.VM, s protocol.Sandbox) (protocol.RuntimeState, error) {
	var zero protocol.RuntimeState
	if err := a.validate(ctx, s); err != nil {
		return zero, err
	}
	unlock, err := a.begin()
	if err != nil {
		return zero, err
	}
	defer unlock()
	r, err := a.read(vm.Blank.ID)
	if err != nil || !r.Blank || r.Builder || r.Allocation != nil || !runtimeutil.SameMachine(vm.Blank, r.Sandbox) || !warmpool.Eligible(s) || s.Environment != r.Sandbox.Environment || s.Resources != r.Sandbox.Resources {
		return zero, errors.New("invalid pool binding")
	}
	if err = a.checkLocalStop(r.Sandbox.ID, true); err != nil {
		return zero, err
	}
	if err = a.checkLocalStop(s.ID, true); err != nil {
		return zero, err
	}
	if err = a.rejectHostOverrides(); err != nil {
		return zero, err
	}
	if _, err = a.checkHostRecipe(r, s); err != nil {
		return zero, err
	}
	helper, err := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if err != nil || helper.SHA256 != r.HelperSHA256 {
		return zero, errors.New("guest helper changed")
	}
	if _, err = os.Lstat(filepath.Dir(a.recPath(s.ID))); !errors.Is(err, os.ErrNotExist) {
		return zero, errors.New("target already assigned")
	}
	if exists, err := a.workspaceExistsLocked(ctx, s.WorkDiskID); err != nil || exists {
		return zero, errors.Join(errors.New("target disk unavailable"), err)
	}
	state, err := a.limaState(ctx, r)
	if err != nil || state.State != "running" {
		return zero, errors.New("blank no longer ready")
	}
	temp, err := os.MkdirTemp(a.cfg.StateDir, ".claim-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(temp)
	if err = runtimeutil.RotateWarmKeys(ctx, a.run, a.endpoint(r), temp, s.ID, vm.BootID, r.HelperSHA256); err != nil {
		return zero, err
	}
	old := r.Dir
	r.Origin, r.Sandbox, r.Dir, r.Blank = vm.Blank.ID, s, temp, false
	state, err = a.limaState(ctx, r)
	if err != nil || state.State != "running" {
		return zero, errors.New("claimed identity not verified")
	}
	// RotateWarmKeys verified the new pin, identity, boot, workspace and helper.
	state.Ready, state.BootID = true, vm.BootID
	if err = a.checkLocalStop(s.ID, true); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	r.Dir = filepath.Dir(a.recPath(s.ID))
	if err = runtimeutil.AtomicJSON(filepath.Join(temp, "record.json"), r); err != nil {
		return zero, err
	}
	for _, file := range []string{"user_key", "host_key"} {
		if err = os.Remove(filepath.Join(old, file)); err != nil {
			return zero, err
		}
	}
	if err = os.Rename(temp, r.Dir); err != nil {
		return zero, err
	}
	_ = os.RemoveAll(old)
	return state, nil
}

func (a *Adapter) sweepBlanks(ctx context.Context) error {
	unlock, err := a.begin()
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var blanks []record
	assigned := map[string]record{}
	for _, e := range entries {
		r, err := a.read(e.Name())
		if err != nil {
			return err
		}
		if r.Blank {
			blanks = append(blanks, r)
		} else {
			assigned[r.Name] = r
		}
	}
	for _, r := range blanks {
		if tenant, ok := assigned[r.Name]; ok {
			if tenant.Origin != r.Sandbox.ID {
				return errors.New("ambiguous pool ownership")
			}
			if err = os.RemoveAll(r.Dir); err != nil {
				return err
			}
			continue
		}
		if err = a.discardLocked(ctx, r.Sandbox); err != nil {
			return err
		}
	}
	return nil
}

func (a *Adapter) PauseWarmPool() (func() bool, func()) { return a.pool.PauseAndDrain() }
