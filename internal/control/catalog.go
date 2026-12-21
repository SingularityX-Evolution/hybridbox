package control

import (
	"net/http"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func visibleNodes(a actor, nodes []protocol.Node) []protocol.Node {
	out := nodes[:0]
	for _, n := range nodes {
		if a.projects[n.Project] {
			out = append(out, publicNode(n))
		}
	}
	return out
}

func visibleStorage(a actor, profiles []protocol.StorageProfile) []protocol.StorageProfile {
	out := profiles[:0]
	for _, p := range profiles {
		if a.projects[p.Project] {
			out = append(out, p)
		}
	}
	return out
}

// catalog preserves the four individual directory endpoints' visibility while
// authenticating once and reading one snapshot under the existing server lock.
func (s *Server) catalog(w http.ResponseWriter, r *http.Request, a actor) error {
	objects, err := listKinds(s.store.db, "node", "sandbox", "operation", "storage", "managed-process", "sandbox-shares", "revoked-member")
	if err != nil {
		return err
	}
	nodes, err := decodeKind[protocol.Node](objects, "node")
	if err != nil {
		return err
	}
	nodes = visibleNodes(a, nodes)
	sandboxes, visible, err := s.sandboxInventory(a, objects)
	if err != nil {
		return err
	}
	operations, err := decodeKind[protocol.Operation](objects, "operation")
	if err != nil {
		return err
	}
	storage, err := decodeKind[protocol.StorageProfile](objects, "storage")
	if err != nil {
		return err
	}
	out := protocol.Catalog{Nodes: nodes, Sandboxes: sandboxes, Operations: []protocol.Operation{}, Storage: visibleStorage(a, storage)}
	for _, op := range operations {
		if a.projects[op.Project] && operationInInventory(a, op, visible) {
			out.Operations = append(out.Operations, op)
		}
	}
	processes, err := decodeKind[storedProcess](objects, "managed-process")
	if err != nil {
		return err
	}
	// Match workloadSandbox: sharing a VM does not also grant access to
	// managed process details. Keep the one-query inventory snapshot.
	workloads := make(map[string]bool, len(sandboxes))
	for _, box := range sandboxes {
		workloads[box.ID] = canRead(a, box.Owner)
	}
	for _, p := range processes {
		if workloads[p.SandboxID] {
			out.Processes = append(out.Processes, p.ProcessStatus)
		}
	}
	write(w, 200, out)
	return nil
}
