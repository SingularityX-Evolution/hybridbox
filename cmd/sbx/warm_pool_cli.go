package main

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func init() { warmPoolNodeCommand = warmStatus }

func warmStatus(a *app, ctx context.Context, args []string) error {
	const usage = "usage: sbx node warm-pool status [--node ID] [--json]"
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		_, err := fmt.Fprintln(a.out, usage)
		return err
	}
	if len(args) == 0 || args[0] != "status" {
		return errors.New(usage)
	}
	fs := a.flags("node warm-pool status")
	id := fs.String("node", "", "node ID (defaults to the only visible node)")
	asJSON := fs.Bool("json", a.json, "machine-readable output")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *id != "" && !protocol.ValidID(*id) {
		return errors.New("expected --node ID")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	if *id == "" {
		var nodes []protocol.Node
		if err = c.Do(ctx, "GET", "/v1/nodes", nil, &nodes, ""); err != nil {
			return err
		}
		if len(nodes) != 1 || !protocol.ValidID(nodes[0].ID) {
			return errors.New("specify --node ID when the project has zero or multiple nodes")
		}
		*id = nodes[0].ID
	}
	var view protocol.WarmPoolStatus
	if err = c.Do(ctx, "GET", "/v1/nodes/"+*id+"/warm-pool", nil, &view, ""); err != nil {
		return err
	}
	if err = view.Validate(); err != nil {
		return err
	}
	if *asJSON {
		a.json = true
		return a.print(view)
	}
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ENVIRONMENT\tVCPU\tMEMORY-MIB\tDISK-GIB\tTARGET\tREADY\tWARMING")
	for _, b := range view.Buckets {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", b.Environment, b.VCPU, b.MemoryMiB, b.DiskGiB, b.Target, b.Ready, b.Warming)
	}
	return w.Flush()
}
