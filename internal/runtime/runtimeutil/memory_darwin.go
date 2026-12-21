//go:build darwin

package runtimeutil

import "golang.org/x/sys/unix"

func hostMemoryMiB() (int, error) {
	n, err := unix.SysctlUint64("hw.memsize")
	return int(n >> 20), err
}
