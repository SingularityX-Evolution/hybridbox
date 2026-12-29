package bds

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A cold page can require multiple remote round trips. Bound each kernel
// request to four BDS pages or one larger native page.
type queueLimits struct{ max, ahead uint64 }

func queueValue(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

func setQueueValue(path string, want uint64) error {
	v, err := queueValue(path)
	if err != nil || v == want {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.FormatUint(want, 10))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if v, err = queueValue(path); err != nil {
		return err
	}
	if v != want {
		return ErrRange
	}
	return nil
}

func readQueueLimits(dir string) (queueLimits, error) {
	m, err := queueValue(filepath.Join(dir, "max_sectors_kb"))
	if err != nil {
		return queueLimits{}, err
	}
	if m == 0 {
		return queueLimits{}, ErrRange
	}
	a, err := queueValue(filepath.Join(dir, "read_ahead_kb"))
	return queueLimits{m, a}, err
}

func (q queueLimits) apply(dir string) error {
	// Updating max_sectors_kb can reset read_ahead_kb.
	if err := setQueueValue(filepath.Join(dir, "max_sectors_kb"), q.max); err != nil {
		return err
	}
	return setQueueValue(filepath.Join(dir, "read_ahead_kb"), q.ahead)
}

// Keep the original limits in the root-owned run directory. A replacement
// worker must restore them after binding the same device, even on a local
// attach. A failed restoration retains the receipt for the next attempt.
func restoreQueue(dir, receipt string, device uint64) error {
	raw, err := os.ReadFile(receipt)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved queueLimits
	var id uint64
	if _, err := fmt.Sscanf(string(raw), "%d %d %d", &id, &saved.max, &saved.ahead); err != nil || id != device || saved.max == 0 {
		return ErrRange
	}
	if err := saved.apply(dir); err != nil {
		return err
	}
	return os.Remove(receipt)
}

func prepareQueue(dir, receipt string, device uint64, remote bool) error {
	if err := restoreQueue(dir, receipt, device); err != nil || !remote {
		return err
	}
	q, err := readQueueLimits(dir)
	if err != nil {
		return err
	}
	data := fmt.Appendf(nil, "%d %d %d", device, q.max, q.ahead)
	return replace(filepath.Dir(receipt), filepath.Base(receipt), data, nil)
}

func remoteLimit(previous, pageKiB uint64) uint64 {
	return min(previous, max(16, pageKiB))
}

func tuneRemoteQueue(dir string, seconds uint64) error {
	prev, err := readQueueLimits(dir)
	if err != nil {
		return err
	}
	if err = (queueLimits{max: remoteLimit(prev.max, uint64(os.Getpagesize()/1024))}).apply(dir); err != nil {
		return err
	}
	// Some kernels expose only NBD_SET_TIMEOUT.
	err = setQueueValue(filepath.Join(dir, "io_timeout"), seconds*1000)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
