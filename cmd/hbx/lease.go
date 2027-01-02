package main

import (
	"context"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) lease(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "get" && args[0] != "renew" && args[0] != "release") {
		return usageError("lease requires get, renew or release")
	}
	action := args[0]
	fs := a.flags("lease " + action)
	var req protocol.LeaseRequest
	if action != "get" {
		fs.StringVar(&req.LeaseID, "lease-id", "", "lease ID from create")
		fs.Uint64Var(&req.ExpectedLeaseEpoch, "expected-lease-epoch", 0, "current lease epoch")
		if action == "renew" {
			fs.Int64Var(&req.TTLSeconds, "ttl-seconds", 0, "extend the lease by this many seconds")
		}
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) {
		return usageError("lease requires a sandbox ID")
	}
	if action != "get" && (req.LeaseID == "" || req.ExpectedLeaseEpoch == 0) {
		return usageError("lease mutation requires --lease-id and --expected-lease-epoch")
	}
	if action == "renew" && req.TTLSeconds <= 0 {
		return usageError("renew requires positive --ttl-seconds")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	var b protocol.Sandbox
	switch action {
	case "get":
		b, err = c.SandboxLease(ctx, fs.Arg(0))
	case "renew":
		b, err = c.RenewSandboxLease(ctx, fs.Arg(0), req)
	case "release":
		b, err = c.ReleaseSandboxLease(ctx, fs.Arg(0), req)
	}
	if err != nil {
		return err
	}
	return a.print(b)
}
