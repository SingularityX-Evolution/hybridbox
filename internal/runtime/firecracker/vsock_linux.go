//go:build linux

package firecracker

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func bindEndpoint(source, target string) error {
	if source == "" {
		return errors.New("unapproved vsock endpoint")
	}
	if err := SecurePath(filepath.Dir(source)); err != nil {
		return err
	}
	s, err := unix.Open(source, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	var src unix.Stat_t
	if err := unix.Fstat(s, &src); err != nil || src.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("approved endpoint is not a Unix socket")
	}
	if err := unbindEndpoint(target); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	// Attach the selected socket inode to the held target fd. No pathname
	// under a VMM-writable directory is resolved by the privileged mount.
	tree, err := unix.OpenTree(s, "", unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(tree)
	return unix.MoveMount(tree, "", int(f.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
}

func unbindEndpoint(target string) error {
	parent, err := unix.Open(filepath.Dir(target), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	name := filepath.Base(target)
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFSOCK:
		// Detach the mount even if a connection or an earlier probe
		// still references its inode. The parent fd pins the jail path.
		path := "/proc/self/fd/" + strconv.Itoa(parent) + "/" + name
		if err := unix.Unmount(path, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil {
			return err
		}
	case unix.S_IFREG:
		if st.Uid != 0 {
			return errors.New("refusing unknown vsock socket placeholder")
		}
	default:
		return errors.New("refusing unknown vsock socket artifact")
	}
	return unix.Unlinkat(parent, name, 0)
}
