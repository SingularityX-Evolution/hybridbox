//go:build linux

package guest

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// Clone a detached mount before attaching it to the caller namespace. The
// legacy MS_BIND syscall rejects source mounts owned by another namespace.
func cloneMount(pid int, target string) error {
	// setns is per-thread. This dedicated locked goroutine restores the mount
	// namespace before attaching the clone, then exits while still locked so
	// Go retires the thread and its private filesystem-attribute context.
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		original, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- err
			return
		}
		defer unix.Close(original)
		source, err := unix.Open(fmt.Sprintf("/proc/%d/ns/mnt", pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- err
			return
		}
		defer unix.Close(source)
		// Go's other threads share fs_struct; mount setns requires a private
		// filesystem-attribute context for this thread.
		if err = unix.Unshare(unix.CLONE_FS); err != nil {
			done <- err
			return
		}
		if err = unix.Setns(source, unix.CLONE_NEWNS); err != nil {
			done <- err
			return
		}
		fd, cloneErr := unix.OpenTree(unix.AT_FDCWD, target, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
		if fd >= 0 {
			defer unix.Close(fd)
		}
		if err = unix.Setns(original, unix.CLONE_NEWNS); err != nil {
			done <- fmt.Errorf("restore mount namespace: %w", err)
			return
		}
		if cloneErr != nil {
			done <- fmt.Errorf("clone FUSE mount: %w", cloneErr)
			return
		}
		done <- attachMount(fd, target)
	}()
	return <-done
}

func attachMount(fd int, target string) error {
	var stat unix.Statfs_t
	err := unix.Fstatfs(fd, &stat)
	if err != nil {
		return err
	}
	if stat.Type != unix.FUSE_SUPER_MAGIC {
		return fmt.Errorf("source is not a FUSE filesystem")
	}
	if err = unix.MoveMount(fd, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("attach FUSE mount: %w", err)
	}
	return nil
}
