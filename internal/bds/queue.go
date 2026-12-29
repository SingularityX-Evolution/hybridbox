package bds

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A cold page can require multiple remote round trips. Bound each kernel
// request to four pages and let the guest decide how much to prefetch.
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

func tuneRemoteQueue(dir string, seconds uint64) error {
	prev, err := readQueueLimits(dir)
	if err != nil {
		return err
	}
	if err = (queueLimits{max: min(prev.max, 16)}).apply(dir); err != nil {
		return err
	}
	// Some kernels expose only NBD_SET_TIMEOUT.
	err = setQueueValue(filepath.Join(dir, "io_timeout"), seconds*1000)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
