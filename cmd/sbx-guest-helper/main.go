package main

import (
	"context"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "ssh-serve":
			if err := guest.ServeSSH(ctx, os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "isolated SSH unavailable")
				os.Exit(1)
			}
			return
		case "list-ports":
			if err := guest.WriteListeningPortsJSON(os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "listening ports inspection failed")
				os.Exit(1)
			}
			return
		case "install-juicefs":
			if err := guest.InstallJuiceFSHelper(os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "JuiceFS installation rejected")
				os.Exit(1)
			}
			return
		case "snapshot-export":
			if err := guest.ExportWorkspaceStream(ctx, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "workspace snapshot export failed")
				os.Exit(1)
			}
			return
		case "snapshot-import":
			if err := guest.ImportWorkspaceStream(ctx, os.Stdin); err != nil {
				fmt.Fprintln(os.Stderr, "workspace snapshot import failed")
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) == 3 && os.Args[1] == "install-storage-plugin" {
		if err := guest.InstallStoragePluginHelper(os.Args[2], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "storage plugin installation rejected")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "unsupported guest helper invocation")
		os.Exit(1)
	}
	if err := guest.ServeVersionedHelper(ctx, os.Stdin, os.Stdout, version); err != nil {
		fmt.Fprintln(os.Stderr, "invalid guest helper request")
		os.Exit(1)
	}
}
