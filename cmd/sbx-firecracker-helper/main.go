//go:build linux

// The root host helper starts this private per-VMM process. Do not expose
// it in sudoers. It requires inherited ownership and VMM descriptors.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if os.Geteuid() != 0 || len(os.Args) != 1 || firecracker.ServeDataDrive(ctx) != nil {
		os.Exit(1)
	}
}
