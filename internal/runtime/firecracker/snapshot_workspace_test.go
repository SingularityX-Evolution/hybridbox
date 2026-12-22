package firecracker

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type stubSnapshotRunner struct {
	state protocol.RuntimeState
}

func (r stubSnapshotRunner) Run(_ context.Context, _ []string, input []byte, _ string, _ ...string) ([]byte, error) {
	var q Request
	_ = json.Unmarshal(input, &q)
	return json.Marshal(Response{State: r.state})
}

func TestFirecrackerSnapshotWorkspaceRequiresRunning(t *testing.T) {
	adapter := New(Config{
		StateDir: t.TempDir(),
		Runner:   stubSnapshotRunner{state: protocol.RuntimeState{ID: "sbx-one", State: "stopped"}},
	})
	sb := protocol.Sandbox{ID: "sbx-one"}
	if err := adapter.ExportWorkspaceTree(context.Background(), sb, func(protocol.SnapshotEntry, io.Reader) error { return nil }); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("expected stopped error on export, got %v", err)
	}
	if err := adapter.ImportWorkspaceTree(context.Background(), sb, nil, nil); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("expected stopped error on import, got %v", err)
	}
}
