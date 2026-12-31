package macvz

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// CheckHostStorage is local-only: the node independently revalidates the pinned
// mount and immutable share recipes without accepting a host path from control.
func (a *Adapter) CheckHostStorage(_ context.Context, b protocol.Sandbox) (bool, error) {
	r, e := a.read(b.ID)
	if e != nil {
		return false, e
	}
	return a.checkHostRecipe(r, b)
}

func (a *Adapter) checkHostRecipe(r record, b protocol.Sandbox) (bool, error) {
	current, e := hoststorage.Resolve(a.cfg.HostStorageFile, b)
	if e != nil {
		return len(r.HostMounts) > 0, e
	}
	if !reflect.DeepEqual(r.HostMounts, current) {
		return len(r.HostMounts) > 0 || len(current) > 0, errors.New("host storage policy changed; create a new sandbox after approval")
	}
	return len(r.HostMounts) > 0, nil
}

func (a *Adapter) rejectHostOverrides() error {
	// Lima merges these files into every instance, including array fields. This
	// node owns its private LIMA_HOME; no ambient policy may add another share.
	for _, name := range []string{"default.yaml", "override.yaml"} {
		if _, err := os.Lstat(filepath.Join(a.home(), "_config", name)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("host storage requires no Lima default or override configuration")
		}
	}
	return nil
}

func (a *Adapter) hostTemplate(r record, cfg map[string]any, systemScript string) error {
	if len(r.HostMounts) == 0 {
		return nil
	}
	// This is a new, separate disk layout. Never convert an existing plain/CE VM:
	// Lima's normal disk script expects lima-<disk> on a partition, whereas the
	// original plain recipe uses an ext4 filesystem on the whole disk.
	if r.Sandbox.VolumeID != "" {
		return applyHostShares(r, cfg)
	}
	label := "lima-" + r.Disk
	boot := fmt.Sprintf(`#!/bin/sh
set -eu
test -b /dev/vdb
test "$(blockdev --getsize64 /dev/vdb)" = "%d"
if [ ! -b /dev/vdb1 ]; then
  test -z "$(wipefs --noheadings --output TYPE /dev/vdb)"
  printf 'label: gpt\n, , L\n' | sfdisk /dev/vdb
  udevadm settle
  test -b /dev/vdb1
  mkfs.ext4 -q -L '%s' /dev/vdb1
fi
test "$(blkid -s TYPE -o value /dev/vdb1)" = ext4
test "$(blkid -s LABEL -o value /dev/vdb1)" = '%s'
`, int64(r.Sandbox.Resources.DiskGiB)<<30, label, label)
	start := strings.Index(systemScript, "# Plain Lima skips")
	end := strings.Index(systemScript, "chown sbx /workspace")
	if start < 0 || end < start {
		return errors.New("workspace template boundary missing")
	}
	workspace := fmt.Sprintf("test -b /dev/vdb1\ntest \"$(blkid -s LABEL -o value /dev/vdb1)\" = '%s'\nmountpoint -q /workspace || mount -o nodev,nosuid /dev/vdb1 /workspace\n", label)
	systemScript = systemScript[:start] + workspace + systemScript[end:]
	cfg["additionalDisks"] = []any{map[string]any{"name": r.Disk, "format": false, "fsType": "ext4"}}
	cfg["provision"] = []any{map[string]any{"mode": "dependency", "skipDefaultDependencyResolution": true, "script": "#!/bin/sh\nexit 0\n"}, map[string]any{"mode": "boot", "script": boot}, map[string]any{"mode": "system", "script": systemScript}}
	return applyHostShares(r, cfg)
}
func applyHostShares(r record, cfg map[string]any) error {
	mounts := make([]any, 0, len(r.HostMounts))
	for _, m := range r.HostMounts {
		mounts = append(mounts, map[string]any{"location": m.Source, "mountPoint": m.Target, "writable": false})
	}
	cfg["plain"] = false
	cfg["mountType"] = "virtiofs"
	cfg["mounts"] = mounts
	// Non-plain mode must not introduce Lima's automatic network/proxy/host-home
	// conveniences. Only the explicit read-only data share crosses the boundary.
	cfg["portForwards"] = []any{map[string]any{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, "guestPortRange": []int{1, 65535}, "proto": "any", "ignore": true}}
	cfg["copyToHost"] = []any{}
	cfg["guestInstallPrefix"] = "/usr/local"
	return nil
}

func hostMountHealthCommand(mounts []hoststorage.Mount) string {
	var b strings.Builder
	for _, m := range mounts {
		// Target validation permits no shell metacharacters. findmnt --mountpoint
		// insists on this exact mounted filesystem rather than a parent filesystem.
		tag := sha256.Sum256([]byte(m.Source + ":" + m.Target))
		fmt.Fprintf(&b, "; test \"$(findmnt -rn --mountpoint '%s' -o SOURCE)\" = 'lima-%x' || exit 71; test \"$(findmnt -rn --mountpoint '%s' -o FSTYPE)\" = virtiofs || exit 72; findmnt -rn --mountpoint '%s' -o OPTIONS | tr ',' '\\n' | grep -qx ro || exit 73; test -d '%s' && ls -U '%s' >/dev/null || exit 74", m.Target, tag[:8], m.Target, m.Target, m.Target, m.Target)
	}
	return b.String()
}

func hostProbeFailure(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "HostStorageGuestProbeContextExpired"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case 71:
			return "HostStorageMountSourceMismatch"
		case 72:
			return "HostStorageMountTypeMismatch"
		case 73:
			return "HostStorageMountNotReadOnly"
		case 74:
			return "HostStorageMountUnreadable"
		case 255:
			return "HostStorageSSHUnavailable"
		}
	}
	return "HostStorageGuestIdentityWorkspaceOrHelperUnavailable"
}
