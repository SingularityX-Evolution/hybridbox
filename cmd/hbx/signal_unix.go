//go:build !windows

package main

import (
	"os"
	"syscall"
)

// shutdownSignals cancels in-flight work on Ctrl-C and on service-manager
// termination (SIGTERM).
func shutdownSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
