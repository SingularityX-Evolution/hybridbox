package runtimeutil

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// CloneDisk creates a new inode on the source volume. Callers must hold
// their lifecycle lock until the destination has been published.
func CloneDisk(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
		return errors.New("invalid clone source")
	}
	parent, err := os.Lstat(filepath.Dir(dst))
	if err != nil || !parent.IsDir() || info.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
		return errors.New("disk clone requires a single volume")
	}
	if err = cloneDisk(src, dst); err != nil {
		return err
	}
	out, err := os.Lstat(dst)
	if err != nil || !out.Mode().IsRegular() || os.SameFile(info, out) || out.Size() != info.Size() {
		_ = os.Remove(dst)
		return errors.New("disk clone verification failed")
	}
	return nil
}

func ProbeClone(dir string) error {
	temp, err := os.MkdirTemp(dir, ".clone-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	src := filepath.Join(temp, "source")
	if err = os.WriteFile(src, make([]byte, 4096), 0600); err != nil {
		return err
	}
	return CloneDisk(src, filepath.Join(temp, "copy"))
}
