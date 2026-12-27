package firecracker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FS_IOC_MEASURE_VERITY fills a variable-length digest after the header.
// Ordinary files and unsupported algorithms always use full verification.
func verityDigest(f *os.File) string {
	var result struct {
		header unix.FsverityDigest
		digest [sha256.Size]byte
	}
	result.header.Size = sha256.Size
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), unix.FS_IOC_MEASURE_VERITY, uintptr(unsafe.Pointer(&result)))
	if errno != 0 || result.header.Algorithm != unix.FS_VERITY_HASH_ALG_SHA256 || result.header.Size != sha256.Size {
		return ""
	}
	return hex.EncodeToString(result.digest[:])
}

func blockDevice(path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", errors.New("invalid drive type")
	}
	if unix.Major(st.Dev) == 0 {
		return "", errors.New("state_dir must use a standard block device for io.max")
	}
	dev := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	dir, err := filepath.EvalSymlinks("/sys/dev/block/" + dev)
	if err != nil {
		return "", fmt.Errorf("cannot determine io.max block device: %w", err)
	}
	// blk-throttle accepts whole devices, not partition numbers.
	if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
		parent, err := os.ReadFile(filepath.Join(filepath.Dir(dir), "dev"))
		if err != nil {
			return "", err
		}
		dev = strings.TrimSpace(string(parent))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return dev, nil
}

func preallocate(f *os.File, size int64) error {
	for {
		err := unix.Fallocate(int(f.Fd()), 0, 0, size)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
