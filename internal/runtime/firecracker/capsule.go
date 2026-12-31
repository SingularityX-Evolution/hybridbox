package firecracker

import (
	"context"
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (h *Helper) capsuleFiles(ctx context.Context, r fcRecord, rootfs string, inject bool) error {
	c := r.Sandbox.Capsule
	if c == nil {
		return nil
	}
	if r.Sandbox.VolumeID != c.VolumeID || r.Sandbox.Project != c.Project || r.Sandbox.NetworkPolicy == nil || r.Sandbox.NetworkPolicy.Locality == nil || *r.Sandbox.NetworkPolicy.Locality != c.Profile || r.CoW != protocol.CoWModeCopy {
		return errors.New("capsule requires bound private disk")
	}
	files, err := c.Files()
	if err != nil {
		return err
	}
	for path, want := range files {
		if inject {
			src := filepath.Join(h.dir(r.Sandbox.ID), "capsule-"+filepath.Base(path))
			if err = os.WriteFile(src, []byte(want), 0600); err != nil {
				return err
			}
			defer os.Remove(src)
			for _, cmd := range []string{"rm " + path, "write " + src + " " + path, "set_inode_field " + path + " mode 0100644"} {
				if _, err = h.run(ctx, nil, "debugfs", "-w", "-R", cmd, rootfs); err != nil {
					return err
				}
			}
		}
		got, err := h.run(ctx, nil, "debugfs", "-R", "cat "+path, rootfs)
		if err != nil || string(got) != want {
			return errors.New("capsule boot file mismatch")
		}
	}
	return h.capsuleLocaltime(ctx, rootfs, c.LocaltimeTarget(), inject)
}

// Short ext4 symlinks live inside the inode; longer targets use a data block.
// Check both the inode type and the exact target, including on cold boot.
func (h *Helper) capsuleLocaltime(ctx context.Context, rootfs, target string, inject bool) error {
	if inject {
		for _, cmd := range []string{"rm /etc/localtime", "symlink /etc/localtime " + target} {
			if _, err := h.run(ctx, nil, "debugfs", "-w", "-R", cmd, rootfs); err != nil {
				return err
			}
		}
	}
	stat, err := h.run(ctx, nil, "debugfs", "-R", "stat /etc/localtime", rootfs)
	if err != nil || !strings.Contains(string(stat), "Type: symlink") {
		return errors.New("capsule localtime is not a symlink")
	}
	for _, line := range strings.Split(string(stat), "\n") {
		if strings.TrimSpace(line) == "Fast link dest: "+strconv.Quote(target) {
			return nil
		}
	}
	got, err := h.run(ctx, nil, "debugfs", "-R", "cat /etc/localtime", rootfs)
	if err != nil || string(got) != target {
		return errors.New("capsule localtime mismatch")
	}
	return nil
}
