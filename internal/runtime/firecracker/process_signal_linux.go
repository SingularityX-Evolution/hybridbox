package firecracker

import (
	"os"

	"golang.org/x/sys/unix"
)

func signalJailProcess(proc *os.File) error {
	// Linux accepts an open /proc/PID directory as a PID file descriptor.
	// A numeric PID fallback would lose the identity already verified.
	return unix.PidfdSendSignal(int(proc.Fd()), unix.SIGKILL, nil, 0)
}
