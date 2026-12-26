//go:build !windows

package main

import "os"

func safeSSHDir(st os.FileInfo, managed bool) bool {
	// OpenSSH allows a readable parent, but it must not be writable by others.
	if managed {
		return st.Mode().Perm()&0077 == 0
	}
	return st.Mode().Perm()&0022 == 0
}
