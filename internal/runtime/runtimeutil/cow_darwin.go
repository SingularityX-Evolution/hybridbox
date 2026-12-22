package runtimeutil

import (
	"golang.org/x/sys/unix"
)

func cloneDisk(src, dst string) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(src, &fs); err != nil {
		return err
	}
	if unix.ByteSliceToString(fs.Fstypename[:]) != "apfs" {
		return unix.ENOTSUP
	}
	return unix.Clonefile(src, dst, unix.CLONE_NOFOLLOW)
}
