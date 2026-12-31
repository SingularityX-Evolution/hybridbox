//go:build darwin

package egress

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Pin each component to the directory we just opened. EvalSymlinks alone
// cannot exclude a rename between checking a name and opening it.
func openLocalFile(path string) (*os.File, error) {
	if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
		return nil, errUnavailable
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	dir, err := unix.Open("/", flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, errUnavailable
	}
	defer func() { unix.Close(dir) }()
	for _, name := range strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/") {
		if name == "" {
			continue
		}
		next, err := unix.Openat(dir, name, flags|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, errUnavailable
		}
		unix.Close(dir)
		dir = next
	}
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Mode&0022 != 0 || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return nil, errUnavailable
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errUnavailable
	}
	fd, err := unix.Openat(dir, filepath.Base(path), flags|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errUnavailable
	}
	f := os.NewFile(uintptr(fd), "locality")
	if !sameLocalFile(path, before, f) {
		f.Close()
		return nil, errUnavailable
	}
	return f, nil
}

func sameLocalFile(path string, before os.FileInfo, f *os.File) bool {
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return false
	}
	if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
		return false
	}
	after, err := os.Lstat(path)
	return err == nil && os.SameFile(opened, after)
}
