package agent

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

type savedSandbox struct {
	MountResults []storage.MountResult     `json:"mount_results,omitempty"`
	RestoredFrom string                    `json:"restored_from,omitempty"`
	Sandbox      protocol.Sandbox          `json:"sandbox"`
	Profiles     []protocol.StorageProfile `json:"profiles"`
}
type savedOperation struct {
	Command protocol.Command          `json:"command"`
	Result  *protocol.OperationResult `json:"result,omitempty"`
}
type journal struct {
	Version    int                       `json:"version"`
	Sandboxes  map[string]savedSandbox   `json:"sandboxes"`
	Operations map[string]savedOperation `json:"operations"`
}

func loadJournal(dir string) (journal, error) {
	j := journal{Version: 1, Sandboxes: map[string]savedSandbox{}, Operations: map[string]savedOperation{}}
	err := runtimeutil.ReadJSON(filepath.Join(dir, "journal.json"), &j)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return j, err
	}
	if j.Version != 1 || j.Sandboxes == nil || j.Operations == nil {
		return j, errors.New("invalid node journal")
	}
	return j, nil
}
func (j *journal) save(dir string) error {
	return runtimeutil.AtomicJSON(filepath.Join(dir, "journal.json"), j)
}
