package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func diskSpaceOK(free, required, reserve int64) bool {
	return required >= 0 && reserve > 0 && free >= reserve && free-reserve >= required
}

func allocatedBytes(info os.FileInfo) int64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return 0
}

func (h *Helper) checkDiskSpace(path string, required int64) error {
	c, err := runtimeutil.HostCapacity(filepath.Dir(path))
	if err != nil {
		return err
	}
	reserve := int64(h.limits().MinFreeDiskGiB) * runtimeutil.GiB
	if !diskSpaceOK(c.DiskFreeBytes, required, reserve) {
		return errors.New("drive allocation would breach host disk reserve")
	}
	return nil
}

func (h *Helper) allocateDrive(f *os.File, size int64) error {
	allocate := h.reserveDisk
	if allocate == nil {
		allocate = preallocate
	}
	if err := allocate(f, size); err != nil {
		return fmt.Errorf("reserve %s: %w", filepath.Base(f.Name()), err)
	}
	return nil
}

func (h *Helper) verifyAllocation(f *os.File, size int64) error {
	if err := f.Sync(); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || info.Size() != size || (h.reserveDisk == nil && allocatedBytes(info) < size) {
		return errors.New("drive is not fully allocated")
	}
	return h.checkDiskSpace(f.Name(), 0)
}

// Reserve holes after copying and injecting keys, before publication. Older
// retained writable root images get the same treatment on their next boot.
func (h *Helper) reserveRootFS(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return errors.New("invalid writable root image")
	}
	if err := h.checkDiskSpace(path, max(0, info.Size()-allocatedBytes(info))); err != nil {
		return err
	}
	if err := h.allocateDrive(f, info.Size()); err != nil {
		return err
	}
	return h.verifyAllocation(f, info.Size())
}

func (h *Helper) ensureWorkDisk(ctx context.Context, work string, size int64) error {
	if size < runtimeutil.GiB || size > int64(h.limits().MaxDiskGiB)*runtimeutil.GiB {
		return errors.New("workspace exceeds disk budget")
	}
	info, err := os.Lstat(work)
	fresh := errors.Is(err, os.ErrNotExist)
	path := work
	flags := os.O_RDWR | syscall.O_NOFOLLOW
	required := size
	switch {
	case fresh:
		path += ".partial"
		_ = os.Remove(path)
		defer os.Remove(path)
		flags |= os.O_CREATE | os.O_EXCL
	case err != nil:
		return err
	case !info.Mode().IsRegular() || info.Size() != size:
		return errors.New("retained workspace type or size mismatch")
	default:
		required = max(0, size-allocatedBytes(info))
	}
	if err := h.checkDiskSpace(work, required); err != nil {
		return err
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := h.allocateDrive(f, size); err != nil {
		return err
	}
	if fresh {
		if _, err = h.run(ctx, nil, "mkfs.ext4", "-F", "-E", "nodiscard", "-L", "sbx-work", path); err != nil {
			return err
		}
	}
	if err := h.verifyAllocation(f, size); err != nil {
		return err
	}
	if fresh {
		if err := os.Rename(path, work); err != nil {
			return err
		}
		return runtimeutil.SyncDir(filepath.Dir(work))
	}
	return nil
}
