//go:build windows

package main

import (
	"os"
	"syscall"
)

// shutdownSignals cancels in-flight work on every console event the Go
// runtime delivers on Windows: os.Interrupt for Ctrl-C and Ctrl-Break, and
// syscall.SIGTERM, which Go raises for CTRL_CLOSE_EVENT (console window
// closed), CTRL_LOGOFF_EVENT and CTRL_SHUTDOWN_EVENT. A future Windows service
// host (the M1 quota=0 creator egress daemon) must additionally map
// SERVICE_CONTROL_STOP to context cancellation through the service API.
func shutdownSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
