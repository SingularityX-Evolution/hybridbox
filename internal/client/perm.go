package client

import (
	"errors"
	"io/fs"
	"os"
)

// ErrNotPrivateFile reports that a secret-bearing path is not a private
// regular file under the current platform's file privacy rules.
var ErrNotPrivateFile = errors.New("not a private regular file")

// ErrPrivateFileTooLarge reports a private file larger than the caller's limit.
var ErrPrivateFileTooLarge = errors.New("private file exceeds size limit")

// Platform rules:
//   - Unix (perm_unix.go, private_unix.go): a regular file, never a symlink,
//     with no group/other permission bits; directories are created 0700.
//   - Windows (perm_windows.go): no reparse point anywhere on the path, a
//     regular non-device file opened without following reparse points, and an
//     owner plus DACL, read from that same handle, that grant access only to
//     the current user, SYSTEM and Administrators. New files and directories
//     are created with a protected DACL for the current user and SYSTEM.

// LstatPrivateFile verifies that path names a private regular file without
// following a final symlink or reparse point. An empty path is rejected
// explicitly rather than being resolved relative to the working directory.
func LstatPrivateFile(path string) (fs.FileInfo, error) {
	if path == "" {
		return nil, errors.New("private file path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err = verifyPrivateFile(path, info); err != nil {
		return info, err
	}
	return info, nil
}

// ReadPrivateFile returns the contents of a private regular file. On Windows
// the privacy proof and the read use the same open handle, so the path cannot
// be swapped between check and use. limit <= 0 means no size limit. Errors
// from locating the file (such as fs.ErrNotExist) are returned unchanged;
// privacy failures wrap ErrNotPrivateFile and oversize files return
// ErrPrivateFileTooLarge.
func ReadPrivateFile(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("private file path is required")
	}
	return readPrivateFile(path, limit)
}

// EnsurePrivateDir creates dir (and missing parents) so that dir itself is
// private to the current user. On Windows an existing dir must already be
// provably private; it is never silently trusted.
func EnsurePrivateDir(dir string) error {
	if dir == "" {
		return errors.New("private directory path is required")
	}
	return ensurePrivateDir(dir)
}

// WritePrivateFile atomically replaces path with data. The data is written to
// a temporary file in the same directory that is private before any byte is
// written, synced, and then renamed over path.
func WritePrivateFile(path string, data []byte) error {
	if path == "" {
		return errors.New("private file path is required")
	}
	return writePrivateFile(path, data)
}

// CreatePrivateFile creates a new private file at path (failing if it exists)
// and writes data to it.
func CreatePrivateFile(path string, data []byte) error {
	if path == "" {
		return errors.New("private file path is required")
	}
	return createPrivateFile(path, data)
}
