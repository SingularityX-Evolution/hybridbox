//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/onboarding"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) nodeConnect(ctx context.Context, args []string) error {
	fs := a.flags("node connect")
	defaults := protocol.DefaultNodeLimits()
	server := fs.String("server", "", "public HTTPS console origin")
	pair := fs.String("pair", "", "non-secret pairing ID from Add Node")
	token := fs.String("token", "", "pairing ID from Add Node (alias for --pair)")
	upgrade := fs.Bool("upgrade", false, "install a new signed release and restart the enrolled node service without pairing")
	releaseSHA := fs.String("release-sha256", "", "expected SHA256 of the signed release envelope")
	state := fs.String("state", "", "dedicated node state directory (default ~/.hbx-node)")
	name := fs.String("name", "", "node name, defaults to normalized hostname")
	foreground := fs.Bool("foreground", false, "run Agent in foreground instead of the user service")
	timeout := fs.Duration("approval-timeout", 15*time.Minute, "maximum time to wait for administrator approval")
	cpu := fs.Int("max-vcpu", defaults.MaxVCPU, "local hard maximum allocated vCPU")
	mem := fs.Int("max-memory-mib", defaults.MaxMemoryMiB, "local hard maximum allocated memory")
	disk := fs.Int("max-disk-gib", defaults.MaxDiskGiB, "local managed disk budget")
	reserve := fs.Int("min-free-disk-gib", defaults.MinFreeDiskGiB, "local minimum host free disk reserve")
	count := fs.Int("max-vms", defaults.MaxVMs, "local hard maximum concurrently running VMs")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected node connect argument")
	}
	if *token != "" {
		if *pair != "" {
			return errors.New("specify only one of --token and --pair")
		}
		*pair = *token
	}
	if *upgrade {
		var invalid string
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "upgrade", "state", "release-sha256":
			default:
				invalid = f.Name
			}
		})
		if invalid != "" {
			return fmt.Errorf("--upgrade cannot be combined with --%s", invalid)
		}
	}
	if *timeout < time.Second || *timeout > time.Hour {
		return errors.New("approval timeout must be between one second and one hour")
	}
	result, e := onboarding.Connect(ctx, onboarding.Options{
		Upgrade: *upgrade, Server: *server, PairID: *pair, ReleaseSHA256: *releaseSHA, Name: *name, StateDir: *state,
		Foreground: *foreground, ApprovalTimeout: *timeout, Progress: a.errout, DisableDownloadProgress: a.quiet || a.json,
		LocalLimits: protocol.NodeLimits{MaxVCPU: *cpu, MaxMemoryMiB: *mem, MaxDiskGiB: *disk, MinFreeDiskGiB: *reserve, MaxVMs: *count},
	})
	if e != nil {
		return e
	}
	return a.print(result)
}
func (a *app) nodeStatus(ctx context.Context, args []string, doctor bool) error {
	fs := a.flags("node status")
	state := fs.String("state", "", "dedicated node state directory")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected node status argument")
	}
	if *state == "" {
		var e error
		*state, e = onboarding.DefaultStateDir()
		if e != nil {
			return e
		}
	}
	status, e := onboarding.Inspect(ctx, *state, doctor)
	if e != nil {
		return e
	}
	if a.json {
		return a.print(status)
	}
	fmt.Fprintf(a.out, "节点：%s\n状态目录：%s\n", status.NodeID, status.StateDir)
	for _, check := range status.Checks {
		state := "待处理"
		if check.OK {
			state = "通过"
		}
		fmt.Fprintf(a.out, "%s  %s：%s\n", state, check.Name, check.Detail)
	}
	if status.Node != nil && status.Node.Status != nil {
		fmt.Fprintf(a.out, "运行状态：%s  %s\n", status.Node.Status.Phase, status.Node.Status.Reason)
	}
	return nil
}
func (a *app) nodeService(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("node service requires install, start or stop")
	}
	action := args[0]
	if action != "install" && action != "start" && action != "stop" {
		return errors.New("node service requires install, start or stop")
	}
	fs := a.flags("node service " + action)
	state := fs.String("state", "", "dedicated node state directory")
	if e := parse(fs, args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected node service argument")
	}
	if *state == "" {
		var e error
		*state, e = onboarding.DefaultStateDir()
		if e != nil {
			return e
		}
	}
	if e := onboarding.ServiceAction(ctx, *state, action); e != nil {
		return e
	}
	return a.print(map[string]string{"service": action, "state_dir": *state, "vm_effect": "existing VM and disk resources are preserved"})
}
