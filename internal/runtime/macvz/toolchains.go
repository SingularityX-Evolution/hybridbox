package macvz

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
)

// Lima additionalDisks are writable and exclusive. Export just the sealed
// file via a read-only VirtioFS directory and open the loop device read-only.
const toolchainMountScript = `findmnt -rn -M /mnt/hbx-tools -t virtiofs -O ro >/dev/null
test "$(readlink -f /mnt/hbx-tools/layer.ext4)" = /mnt/hbx-tools/layer.ext4
mkdir -p /opt/toolchains
test "$(readlink -f /opt/toolchains)" = /opt/toolchains
mount -t ext4 -o loop,ro,noload,nodev,nosuid /mnt/hbx-tools/layer.ext4 /opt/toolchains
findmnt -rn -M /opt/toolchains -t ext4 -O ro,nodev,nosuid >/dev/null
`

func (a *Adapter) prepareToolchains(ctx context.Context, r *record) error {
	if !r.Sandbox.Toolchains {
		return nil
	}
	if a.cfg.ToolchainCache == nil || r.Blank || r.Builder || r.Origin != "" || r.ClonePending {
		return errors.New("toolchains require an enrolled cold boot")
	}
	sha, err := a.cfg.ToolchainCache(ctx, r.Sandbox.Environment, a.limits().MinFreeDiskGiB)
	if err != nil {
		return err
	}
	if r.ToolchainSHA256 != "" && r.ToolchainSHA256 != sha {
		return errors.New("toolchain identity changed")
	}
	r.ToolchainSHA256 = sha
	if _, err = a.toolchainShare(*r); err != nil {
		return err
	}
	return a.write(*r)
}

func (a *Adapter) toolchainShare(r record) (hoststorage.Mount, error) {
	file, err := onboarding.ToolchainFile(a.cfg.AccountingRoot, r.ToolchainSHA256)
	if err != nil {
		return hoststorage.Mount{}, err
	}
	return hoststorage.Mount{Source: filepath.Dir(file), Target: "/mnt/hbx-tools"}, nil
}
