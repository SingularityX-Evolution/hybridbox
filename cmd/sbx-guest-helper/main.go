package main

import (
	"context"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	if len(os.Args) == 2 && os.Args[1] == "install-juicefs" {
		if err := guest.InstallJuiceFSHelper(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "JuiceFS installation rejected")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "unsupported guest helper invocation")
		os.Exit(1)
	}
	if err := guest.ServeHelper(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "invalid guest helper request")
		os.Exit(1)
	}
}
