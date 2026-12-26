package main

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func runSnapshotCommand(a *app, ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.snapshotUsage()
	}
	switch args[0] {
	case "help", "-h", "--help":
		return a.snapshotUsage()
	case "create":
		return a.snapshotCreate(ctx, args[1:])
	case "list":
		return a.snapshotList(ctx, args[1:])
	case "get":
		return a.snapshotGet(ctx, args[1:])
	case "delete", "rm":
		return a.snapshotDelete(ctx, args[1:])
	default:
		return usagef("unknown snapshot subcommand %q; expected create, list, get or delete", args[0])
	}
}

func (a *app) snapshotUsage() error {
	_, err := fmt.Fprintln(a.out, `hbx snapshot create SANDBOX [--name NAME] [--parent SNAPSHOT_ID] [--idempotency-key KEY] [--wait] [--json]
hbx snapshot list [--sandbox SANDBOX] [--json]
hbx snapshot get SNAPSHOT_ID [--json]
hbx snapshot delete|rm SNAPSHOT_ID [--yes|-y] [--json]`)
	return err
}

func (a *app) snapshotCreate(ctx context.Context, args []string) error {
	fs := a.flags("snapshot create")
	fs.BoolVar(&a.json, "json", a.json, "machine-readable JSON output")
	name := fs.String("name", "", "optional snapshot name")
	parent := fs.String("parent", "", "optional parent snapshot ID for incremental snapshot")
	idem := fs.String("idempotency-key", "", "stable retry key (8-128 bytes)")
	wait := fs.Bool("wait", false, "wait for snapshot operation completion")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError("snapshot create requires one sandbox name or ID")
	}
	if *parent != "" && !protocol.ValidID(*parent) {
		return usageError("invalid --parent snapshot ID")
	}
	key := strings.TrimSpace(*idem)
	if key == "" {
		key = protocol.NewID("request")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	sb, err := resolveSandbox(ctx, c, fs.Arg(0))
	if err != nil {
		return err
	}
	resp, err := c.CreateSnapshot(ctx, sb.ID, protocol.SnapshotCreateRequest{
		Name:             strings.TrimSpace(*name),
		ParentSnapshotID: *parent,
	}, key)
	if err != nil {
		return fmt.Errorf("snapshot create request %s: %w", key, err)
	}
	if *wait {
		opID := resp.Operation.ID
		op, waitErr := waitOperation(ctx, c, opID)
		if op.ID == "" {
			op.ID = opID
		}
		resp.Operation = op
		if waitErr != nil {
			if resp.SnapshotID != "" {
				if updated, gerr := c.GetSnapshot(ctx, resp.SnapshotID); gerr == nil && updated.SnapshotID == resp.SnapshotID {
					resp.Snapshot = updated
				}
			}
			_ = a.printSnapshotCreateResult(resp)
			if resp.Snapshot.Reason != "" && !strings.Contains(waitErr.Error(), resp.Snapshot.Reason) {
				return fmt.Errorf("%w (snapshot %s: %s)", waitErr, resp.SnapshotID, resp.Snapshot.Reason)
			}
			return waitErr
		}
		if resp.SnapshotID == "" {
			_ = a.printSnapshotCreateResult(resp)
			return fmt.Errorf("operation %s succeeded without snapshot ID", opID)
		}
		updated, gerr := c.GetSnapshot(ctx, resp.SnapshotID)
		if gerr != nil {
			_ = a.printSnapshotCreateResult(resp)
			return fmt.Errorf("operation %s snapshot %s verification failed: %w", opID, resp.SnapshotID, gerr)
		}
		if updated.SnapshotID != resp.SnapshotID {
			_ = a.printSnapshotCreateResult(resp)
			return fmt.Errorf("operation %s snapshot ID mismatch: got %q want %q", opID, updated.SnapshotID, resp.SnapshotID)
		}
		resp.Snapshot = updated
		if updated.State != protocol.SnapshotStateReady {
			_ = a.printSnapshotCreateResult(resp)
			reason := updated.Reason
			if reason == "" {
				reason = "snapshot did not reach ready state"
			}
			return fmt.Errorf("operation %s snapshot %s %s: %s", opID, resp.SnapshotID, updated.State, reason)
		}
	}
	return a.printSnapshotCreateResult(resp)
}

func (a *app) printSnapshotCreateResult(resp client.SnapshotCreateResponse) error {
	if a.json {
		return a.print(resp)
	}
	return a.printSnapshotCreate(resp)
}

func resolveSnapshotSandboxFilter(ctx context.Context, c *client.Client, raw string) (string, error) {
	var all []protocol.Sandbox
	if err := c.Do(ctx, "GET", "/v1/sandboxes", nil, &all, ""); err != nil {
		return "", err
	}
	var found *protocol.Sandbox
	for _, s := range all {
		if s.ID == raw {
			return s.ID, nil
		}
		if s.Name == raw {
			if found != nil {
				return "", missing("ambiguous sandbox name; use ID")
			}
			copySandbox := s
			found = &copySandbox
		}
	}
	if found != nil {
		return found.ID, nil
	}
	if protocol.ValidID(raw) {
		return raw, nil
	}
	return "", missing("sandbox not found or not authorized")
}

func (a *app) snapshotList(ctx context.Context, args []string) error {
	fs := a.flags("snapshot list")
	fs.BoolVar(&a.json, "json", a.json, "machine-readable JSON output")
	sandbox := fs.String("sandbox", "", "filter by sandbox name or ID")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError("snapshot list takes no positional arguments")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	sandboxID := strings.TrimSpace(*sandbox)
	if sandboxID != "" {
		resolved, err := resolveSnapshotSandboxFilter(ctx, c, sandboxID)
		if err != nil {
			return err
		}
		sandboxID = resolved
	}
	items, err := c.ListSnapshots(ctx, sandboxID)
	if err != nil {
		return err
	}
	if a.json {
		return a.print(items)
	}
	return a.printSnapshots(items)
}

func (a *app) snapshotGet(ctx context.Context, args []string) error {
	fs := a.flags("snapshot get")
	fs.BoolVar(&a.json, "json", a.json, "machine-readable JSON output")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) {
		return usageError("snapshot get requires one valid snapshot ID")
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	snap, err := c.GetSnapshot(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if a.json {
		return a.print(snap)
	}
	return a.printSnapshotDetail(snap)
}

func (a *app) snapshotDelete(ctx context.Context, args []string) error {
	fs := a.flags("snapshot delete")
	yes := bindYes(fs)
	fs.BoolVar(&a.json, "json", a.json, "machine-readable JSON output")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || !protocol.ValidID(fs.Arg(0)) {
		return usageError("snapshot delete requires one valid snapshot ID")
	}
	if err := a.canPrompt(*yes); err != nil {
		return err
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()

	if !*yes {
		existing, err := c.GetSnapshot(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		if err = a.confirm("snapshot", existing.Name, fs.Arg(0)); err != nil {
			return err
		}
	}
	snap, err := c.DeleteSnapshot(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if a.json {
		return a.print(snap)
	}
	return a.printSnapshotDetail(snap)
}

func (a *app) printSnapshotCreate(resp client.SnapshotCreateResponse) error {
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "SNAPSHOT ID\t%s\n", resp.SnapshotID)
	fmt.Fprintf(w, "OPERATION ID\t%s\n", resp.Operation.ID)
	fmt.Fprintf(w, "OPERATION STATE\t%s\n", resp.Operation.State)
	if resp.Operation.Error != "" {
		fmt.Fprintf(w, "OPERATION ERROR\t%s\n", resp.Operation.Error)
	}
	fmt.Fprintf(w, "SNAPSHOT STATE\t%s\n", resp.Snapshot.State)
	if resp.Snapshot.Reason != "" {
		fmt.Fprintf(w, "SNAPSHOT REASON\t%s\n", resp.Snapshot.Reason)
	}
	if resp.Snapshot.Name != "" {
		fmt.Fprintf(w, "NAME\t%s\n", resp.Snapshot.Name)
	}
	return w.Flush()
}

func (a *app) printSnapshots(items []protocol.Snapshot) error {
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tSANDBOX\tSTATE\tARCH\tLOGICAL\tSTORED\tCHUNKS\tCREATED AT")
	for _, s := range items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			s.SnapshotID, s.Name, s.SourceSandboxID, s.State, s.Arch,
			s.LogicalBytes, s.StoredBytes, s.ChunkCount, s.CreatedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}

func (a *app) printSnapshotDetail(s protocol.Snapshot) error {
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintf(w, "SNAPSHOT ID\t%s\n", s.SnapshotID)
	fmt.Fprintf(w, "NAME\t%s\n", s.Name)
	fmt.Fprintf(w, "PROJECT\t%s\n", s.Project)
	fmt.Fprintf(w, "OWNER\t%s\n", s.Owner)
	fmt.Fprintf(w, "SANDBOX\t%s\n", s.SourceSandboxID)
	if s.ParentSnapshotID != "" {
		fmt.Fprintf(w, "PARENT\t%s\n", s.ParentSnapshotID)
	}
	fmt.Fprintf(w, "STATE\t%s\n", s.State)
	if s.Reason != "" {
		fmt.Fprintf(w, "REASON\t%s\n", s.Reason)
	}
	fmt.Fprintf(w, "ARCH\t%s\n", s.Arch)
	fmt.Fprintf(w, "LOGICAL BYTES\t%d\n", s.LogicalBytes)
	fmt.Fprintf(w, "STORED BYTES\t%d\n", s.StoredBytes)
	fmt.Fprintf(w, "CHUNKS\t%d\n", s.ChunkCount)
	if !s.CreatedAt.IsZero() {
		fmt.Fprintf(w, "CREATED AT\t%s\n", s.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !s.DeletedAt.IsZero() {
		fmt.Fprintf(w, "DELETED AT\t%s\n", s.DeletedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}
