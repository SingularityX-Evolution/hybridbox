package protocol

import (
	"context"
	"io"
)

// A clean miss (false, nil) permits cold creation. A failed claim must
// destroy the claimed machine and never return it to the pool.
type WarmPoolRuntime interface {
	WarmPoolStatus(context.Context) WarmPoolStatus
	ConfigureWarmPool(context.Context, []WarmPoolBucket) error
	ClaimWarmVM(context.Context, Sandbox) (RuntimeState, bool, error)
}

// Export readers are valid only during emit. Import opens regular files
// only and must close each returned stream, including on failure.
type SnapshotWorkspaceRuntime interface {
	ExportWorkspaceTree(ctx context.Context, sb Sandbox, emit func(SnapshotEntry, io.Reader) error) error
	ImportWorkspaceTree(ctx context.Context, sb Sandbox, entries []SnapshotEntry, open func(SnapshotEntry) (io.ReadCloser, error)) error
}

// CoWRuntime accepts explicit node disk policy before probing capabilities.
type CoWRuntime interface {
	ConfigureCoW(context.Context, CoWMode) error
}
