//go:build !windows

package client

import "io/fs"

// checkPrivateFile keeps the original strict POSIX rule: a regular file
// (never a symlink, directory, socket or device) with no group/other bits.
func checkPrivateFile(info fs.FileInfo) error {
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return ErrNotPrivateFile
	}
	return nil
}
