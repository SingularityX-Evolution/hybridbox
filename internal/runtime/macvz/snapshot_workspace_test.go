package macvz

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMacVZSnapshotWorkspaceRequiresRunning(t *testing.T) {
	adapter := New(Config{StateDir: t.TempDir()})
	sb := protocol.Sandbox{ID: "sbx-missing"}
	if err := adapter.ExportWorkspaceTree(context.Background(), sb, func(protocol.SnapshotEntry, io.Reader) error { return nil }); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("expected non-running error on export, got %v", err)
	}
	if err := adapter.ImportWorkspaceTree(context.Background(), sb, nil, nil); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("expected non-running error on import, got %v", err)
	}
}
