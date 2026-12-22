package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ExportWorkspaceTree streams /workspace from a running Firecracker sandbox
// over its pinned management SSH channel using sbx-guest-helper snapshot-export.
func (a *Adapter) ExportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	if !protocol.ValidID(sb.ID) {
		return errors.New("invalid sandbox ID for workspace export")
	}
	state, err := a.Inspect(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("inspect sandbox before snapshot export: %w", err)
	}
	if state.State != "running" {
		return fmt.Errorf("workspace snapshot export requires running Firecracker sandbox (current state: %s)", state.State)
	}
	ep, err := a.Endpoint(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("resolve Firecracker guest endpoint: %w", err)
	}
	return guest.NewSSH(ep).ExportWorkspace(ctx, emit)
}

// ImportWorkspaceTree streams verified snapshot entries into a running Firecracker
// sandbox over its pinned management SSH channel using sbx-guest-helper snapshot-import.
func (a *Adapter) ImportWorkspaceTree(ctx context.Context, sb protocol.Sandbox, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	if !protocol.ValidID(sb.ID) {
		return errors.New("invalid sandbox ID for workspace import")
	}
	state, err := a.Inspect(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("inspect sandbox before snapshot import: %w", err)
	}
	if state.State != "running" {
		return fmt.Errorf("workspace snapshot import requires running Firecracker sandbox (current state: %s)", state.State)
	}
	ep, err := a.Endpoint(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("resolve Firecracker guest endpoint: %w", err)
	}
	return guest.NewSSH(ep).ImportWorkspace(ctx, entries, open)
}

var _ protocol.SnapshotWorkspaceRuntime = (*Adapter)(nil)
