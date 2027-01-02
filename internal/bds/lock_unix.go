//go:build darwin || linux

package bds

import (
	"errors"
	"os"
	"syscall"
)

func flockRetry(fn func() error) error {
	for {
		if err := fn(); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// Lock the directory inode. Replacing a WAL or manifest cannot drop the lock.
func lockDirectory(dir string, nonblocking bool) (*os.File, error) {
	return (fileDir{path: dir}).lock(nonblocking)
}

func (d fileDir) lock(nonblocking bool) (*os.File, error) {
	f, err := d.open(".", os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_EX
	if nonblocking {
		mode |= syscall.LOCK_NB
	}
	err = flockRetry(func() error { return syscall.Flock(int(f.Fd()), mode) })
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func available(dir string) (uint64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return 0, err
	}
	return availableBytes(int64(fs.Bavail), allocationUnit(fs)), nil
}
