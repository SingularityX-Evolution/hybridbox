package bds

import "syscall"

func allocationUnit(fs syscall.Statfs_t) int64 {
	return blockUnit(int64(fs.Frsize), int64(fs.Bsize))
}
