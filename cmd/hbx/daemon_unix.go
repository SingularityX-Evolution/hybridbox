//go:build !windows

package main

const daemonPrivateHint = "Use an owner-only (0600) upstream file. Interrupt or SIGTERM stops the daemon."
