package main

import (
	"os"
	"syscall"
)

// Lstat may describe a reparse point as a directory, e.g. a junction.
// Check even for read-only previews, which skip EnsurePrivateDir.
func safeSSHDir(st os.FileInfo, _ bool) bool {
	data, ok := st.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
