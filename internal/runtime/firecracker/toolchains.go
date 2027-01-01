package firecracker

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
)

// The jail receives a hardlink, never a writable copy or a path supplied by
// control. Keep ownership with root even though the VMM runs as another UID.
func linkToolchains(state, root, sha string) error {
	path, err := onboarding.ToolchainFile(state, sha)
	if err != nil {
		return err
	}
	src, err := os.Lstat(path)
	if err != nil {
		return err
	}
	dest := filepath.Join(root, "toolchains.ext4")
	if err = os.Link(path, dest); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dest)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, src) {
		return errors.New("jail toolchain layer changed")
	}
	return nil
}
