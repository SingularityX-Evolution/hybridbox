package macvz

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

var _ protocol.CoWRuntime = (*Adapter)(nil)

func (a *Adapter) ConfigureCoW(ctx context.Context, mode protocol.CoWMode) (protocol.CoWMode, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	switch mode {
	case protocol.CoWModeCopy:
	case protocol.CoWModeAuto, protocol.CoWModeReflink:
		if err := runtimeutil.ProbeClone(runtimeutil.ExistingCapacityPath(a.cfg.StateDir)); err == nil {
			mode = protocol.CoWModeReflink
		} else if mode == protocol.CoWModeAuto {
			mode = protocol.CoWModeCopy
		} else {
			return "", err
		}
	default:
		return "", errors.New("unsupported VZ disk mode")
	}
	a.cow.Store(mode)
	return mode, nil
}

type goldenDisk struct {
	Key, State, Label string
}

func (a *Adapter) goldenPath(key string) string {
	return filepath.Join(a.cfg.StateDir, "templates", key)
}

func (a *Adapter) goldenKey(s protocol.Sandbox, helper string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("vz-v1/%s/%s/%s/%s/%d", s.Environment.ID, s.Environment.Arch, s.Environment.ImageSHA256, helper, s.Resources.DiskGiB))))
}

func (a *Adapter) golden(key string) (goldenDisk, error) {
	var g goldenDisk
	dir := a.goldenPath(key)
	if err := runtimeutil.ReadJSON(filepath.Join(dir, "manifest.json"), &g); err != nil {
		return g, err
	}
	if !runtimeutil.ValidSHA(key) || g.Key != key || g.State != "stopped" || !protocol.ValidID(g.Label) {
		return g, errors.New("invalid stopped template")
	}
	for _, name := range []string{"disk", "datadisk"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 {
			return g, errors.New("unsealed template")
		}
	}
	return g, nil
}

// Templates are built only from separate offline boots. No tenant instance
// can become a source, even after a successful stop or a failed claim.
func (a *Adapter) ensureGolden(ctx context.Context, s protocol.Sandbox) (err error) {
	if a.cow.Load() != protocol.CoWModeReflink || len(s.Mounts) > 0 || s.TrustedLab {
		return nil
	}
	if err = a.validate(ctx, s); err != nil {
		return err
	}
	helper, err := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if err != nil {
		return err
	}
	key := a.goldenKey(s, helper.SHA256)
	a.goldenMu.Lock()
	defer a.goldenMu.Unlock()
	if _, err = a.golden(key); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err = os.Lstat(a.recPath(s.ID)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Reattaching a retained disk uses a new machine, never a fresh disk pair.
	if exists, err := a.workspaceExists(ctx, s.WorkDiskID); err != nil || exists {
		return err
	}
	blank := warmpool.Blank("mac-vz", s.Environment, s.Resources)
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		err = errors.Join(err, a.discard(clean, blank))
	}()
	state, err := a.create(ctx, blank, true, true)
	if err != nil || !state.Ready {
		return errors.Join(err, errors.New("template bootstrap failed"))
	}
	source, err := a.read(blank.ID)
	if err != nil {
		return err
	}
	// Remove ephemeral identity before sealing the pristine system volume.
	if _, err = a.ssh(ctx, source, nil, "sudo -n sh -ec 'rm -f /home/sbx/.ssh/authorized_keys /etc/ssh/ssh_host_* /var/lib/systemd/random-seed; truncate -s 0 /etc/machine-id; sync'"); err != nil {
		return err
	}
	if state, err = a.Stop(ctx, blank.ID, false); err != nil || state.State != "stopped" {
		return errors.Join(err, errors.New("template did not stop"))
	}
	unlock, err := a.begin()
	if err != nil {
		return err
	}
	defer unlock()
	source, err = a.read(blank.ID)
	if err != nil {
		return err
	}
	return a.seal(ctx, source, key)
}

func (a *Adapter) stopped(ctx context.Context, r record) error {
	state, err := a.limaState(ctx, r)
	if err != nil || state.State != "stopped" {
		return errors.New("disk clone requires stopped instance")
	}
	if live, err := a.hostAgentLive(ctx, r); err != nil || live {
		return errors.New("disk clone requires disconnected host agent")
	}
	return nil
}

func (a *Adapter) seal(ctx context.Context, r record, key string) error {
	if !r.Blank || !r.Builder || r.Allocation != nil || r.Unclean || r.Sandbox.TrustedLab || len(r.HostMounts) != 0 || a.goldenKey(r.Sandbox, r.HelperSHA256) != key {
		return errors.New("untrusted template source")
	}
	if err := a.stopped(ctx, r); err != nil {
		return err
	}
	dest := a.goldenPath(key)
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(filepath.Dir(dest), ".seal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	for name, src := range map[string]string{"disk": filepath.Join(a.home(), r.Name, "disk"), "datadisk": filepath.Join(a.home(), "_disks", r.Disk, "datadisk")} {
		out := filepath.Join(temp, name)
		if err = runtimeutil.CloneDisk(src, out); err != nil {
			return err
		}
		if err = os.Chmod(out, 0400); err != nil {
			return err
		}
	}
	if err = runtimeutil.AtomicJSON(filepath.Join(temp, "manifest.json"), goldenDisk{key, "stopped", r.Disk}); err != nil {
		return err
	}
	if err = os.Rename(temp, dest); err != nil {
		return err
	}
	return runtimeutil.SyncDir(filepath.Dir(dest))
}

// Lima 2.2.1 can provision the system disk during create. Only the call
// that just registered a new directory may discard that unused disk. On
// retry, cloneGolden still refuses every occupied destination.
func (a *Adapter) removeRegistrationDisk(ctx context.Context, r record) error {
	if !r.ClonePending || r.DiskOrigin != "" || r.Origin != "" || r.Builder || r.SourceLabel == "" {
		return errors.New("invalid clone registration")
	}
	dir := filepath.Join(a.home(), r.Name)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("invalid Lima registration directory")
	}
	path := filepath.Join(dir, "disk")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != 5*gib || info.Mode().Perm() != 0600 {
		return errors.New("unexpected Lima registration disk")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		return errors.New("unowned or shared Lima registration disk")
	}
	if err = a.stopped(ctx, r); err != nil {
		return err
	}
	if current, err := os.Lstat(path); err != nil || !os.SameFile(info, current) {
		return errors.New("Lima registration disk changed")
	}
	return os.Remove(path)
}

func (a *Adapter) cloneGolden(ctx context.Context, r record) (err error) {
	if err := a.stopped(ctx, r); err != nil {
		return err
	}
	g, err := a.golden(a.goldenKey(r.Sandbox, r.HelperSHA256))
	if err != nil {
		return err
	}
	if r.SourceLabel != g.Label {
		return errors.New("template identity changed")
	}
	var installed []string
	defer func() {
		if err != nil {
			for _, path := range installed {
				err = errors.Join(err, os.Remove(path))
			}
		}
	}()
	for name, out := range map[string]string{"disk": filepath.Join(a.home(), r.Name, "disk"), "datadisk": filepath.Join(a.home(), "_disks", r.Disk, "datadisk")} {
		if _, err = os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			return errors.New("refusing to replace existing disk")
		}
		if err = runtimeutil.CloneDisk(filepath.Join(a.goldenPath(g.Key), name), out); err != nil {
			return err
		}
		installed = append(installed, out)
		if err = os.Chmod(out, 0600); err != nil {
			return err
		}
	}
	return nil
}
