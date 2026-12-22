//go:build linux

package guest

import "syscall"

func syncWorkspace() {
	syscall.Sync()
}
