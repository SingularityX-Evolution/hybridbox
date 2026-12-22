//go:build linux

package guest

import "syscall"

const defaultMountInfoPath = "/proc/self/mountinfo"

func syncWorkspace() {
	syscall.Sync()
}
