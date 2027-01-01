package main

import (
	"context"
	"flag"
	"fmt"
	"text/tabwriter"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func bindDurability(fs *flag.FlagSet, target *protocol.DurabilityMode) {
	fs.Func("durability", "local_wal (default) or replicated_wal for a new volume", func(s string) error {
		d := protocol.DurabilityMode(s)
		if *target != "" || d == "" || !d.Valid() {
			return usageError("specify local_wal or replicated_wal once")
		}
		*target = d
		return nil
	})
}

func (a *app) volume(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(a.out, `hbx volume create NAME --size-bytes BYTES [--durability local_wal|replicated_wal] [--json]
hbx volume list|ls [--json]
hbx volume get VOLUME_ID [--json]
hbx volume delete|rm VOLUME_ID [--yes] [--json]
hbx volume recover-fence VOLUME_ID --writer-epoch EPOCH --yes [--json]
Recovery can lose writes outside the durable prefix. Stop the previous writer first.`)
		return err
	}
	op := args[0]
	if op == "ls" {
		op = "list"
	}
	if op == "rm" {
		op = "delete"
	}
	fs := a.flags("volume " + op)
	var create protocol.VolumeCreateRequest
	var epoch uint64
	var yes *bool
	switch op {
	case "create":
		bindDurability(fs, &create.Durability)
		fs.StringVar(&create.Name, "name", "", "volume name")
		fs.Uint64Var(&create.SizeBytes, "size-bytes", 0, "capacity in bytes, a 4096-byte multiple up to 1 TiB")
	case "list", "get":
	case "delete", "recover-fence":
		yes = bindYes(fs)
		if op == "recover-fence" {
			fs.Uint64Var(&epoch, "writer-epoch", 0, "expired writer epoch to recover")
		}
	default:
		return usageError("unknown volume command")
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	id := fs.Arg(0)
	switch op {
	case "create":
		if fs.NArg() == 1 && create.Name == "" {
			create.Name = id
		} else if fs.NArg() != 0 {
			return usageError("specify one volume name")
		}
		if !create.Valid() {
			return usageError("volume create requires a valid name and --size-bytes in 4096-byte multiples up to 1 TiB")
		}
	case "list":
		if fs.NArg() != 0 {
			return usageError("volume list takes no arguments")
		}
	default:
		if fs.NArg() != 1 || !protocol.ValidVolumeID(id) {
			return usageError("expected one vol- ID")
		}
	}
	if op == "recover-fence" && (!*yes || epoch == 0) {
		return usageError("recovery risks losing uncommitted writes and requires --writer-epoch and --yes after fencing the writer")
	}
	if op == "delete" {
		if err := a.canPrompt(*yes); err != nil {
			return err
		}
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	var v protocol.Volume
	switch op {
	case "create":
		v, err = c.CreateVolume(ctx, create)
	case "list":
		items, err := c.ListVolumes(ctx)
		if err != nil {
			return err
		}
		if a.json {
			return a.print(items)
		}
		w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tBYTES\tSTATE\tWRITER EPOCH\tUNSEALED\tDURABILITY")
		for _, item := range items {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%t\t%s\n", item.ID, item.Name, item.SizeBytes, item.State, item.WriterEpoch, item.Unsealed, item.Durability.Normalized())
		}
		return w.Flush()
	case "get":
		v, err = c.GetVolume(ctx, id)
	case "delete":
		if !*yes {
			existing, err := c.GetVolume(ctx, id)
			if err != nil {
				return err
			}
			if err = a.confirm("volume", existing.Name, id); err != nil {
				return err
			}
		}
		v, err = c.DeleteVolume(ctx, id)
	case "recover-fence":
		v, err = c.RecoverVolumeFence(ctx, id, epoch)
	}
	if err != nil {
		return err
	}
	return a.print(v)
}
