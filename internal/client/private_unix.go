//go:build !windows

package client

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// privateFileHint names the platform privacy rule in user-facing errors.
const privateFileHint = "(0600)"

// checkRawPrivatePath keeps the existing POSIX path semantics: relative and
// dot segments are resolved by the operating system as before.
func checkRawPrivatePath(string) error { return nil }

// verifyPrivateFile applies the POSIX rule from perm_unix.go.
func verifyPrivateFile(_ string, info fs.FileInfo) error { return checkPrivateFile(info) }

func readPrivateFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err = checkPrivateFile(info); err != nil {
		return nil, err
	}
	if limit > 0 && info.Size() > limit {
		return nil, ErrPrivateFileTooLarge
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := io.Reader(f)
	if limit > 0 {
		reader = io.LimitReader(f, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, ErrPrivateFileTooLarge
	}
	return data, nil
}

func ensurePrivateDir(dir string) error { return os.MkdirAll(dir, 0700) }

func writePrivateFile(path string, data []byte) error {
	parent := filepath.Dir(path)
	tmp, err := os.CreateTemp(parent, ".client-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func createPrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

// ReadSettingsFile accepts regular editor settings with ordinary permissions.
func ReadSettingsFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, ErrNotPrivateFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(st, current) {
		return nil, ErrNotPrivateFile
	}
	return io.ReadAll(f)
}

// WriteSettingsFile installs editor settings with mode 0600.
func WriteSettingsFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return ErrNotPrivateFile
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return writePrivateFile(path, data)
}
