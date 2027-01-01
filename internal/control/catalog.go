package control

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (s *Server) inventoryKinds(kinds ...string) []string {
	if s.componentEnabled() {
		return append(kinds, componentKind)
	}
	return kinds
}
func (s *Server) visibleNodes(a actor, objects []storedObject) ([]protocol.Node, error) {
	nodes, err := decodeKind[protocol.Node](objects, "node")
	if err != nil {
		return nil, err
	}
	snapshots := make(map[string]component.Status)
	for _, o := range objects {
		if o.kind != componentKind {
			continue
		}
		var v component.Status
		if json.Unmarshal(o.data, &v) == nil {
			snapshots[o.id] = v
		}
	}
	out := nodes[:0]
	for _, n := range nodes {
		if a.projects[n.Project] {
			n = publicNode(n)
			role := "agent"
			if n.Role == protocol.NodeRoleEgressOnly {
				role = "daemon"
			}
			s.summarizeNode(&n, snapshots[componentID(s.projectOf(n.Project), n.ID, role)])
			out = append(out, n)
		}
	}
	return out, nil
}

// Project a copy so even historical URL fields cannot disclose credentials
// or mutate a profile still needed by a node command.
func publicStorageProfile(p protocol.StorageProfile) protocol.StorageProfile {
	// Keep the metadata-only legacy catalog wire shape unchanged.
	if p.Driver != "" && p.CredentialMode == "" {
		p.CredentialMode = protocol.StorageNodeLocal
	}

	clean := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Opaque != "" || u.Scheme == "" {
			return ""
		}
		u.User = nil
		u.ForceQuery = false
		u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
		return u.String()
	}
	p.MetaURL = clean(p.MetaURL)
	if p.LayerFS != nil {
		c := *p.LayerFS
		c.Endpoint = clean(c.Endpoint)
		p.LayerFS = &c
	}
	if p.JuiceFS != nil {
		c := *p.JuiceFS
		c.Endpoint = clean(c.Endpoint)
		p.JuiceFS = &c
	}
	if p.OSSFS != nil {
		c := *p.OSSFS
		c.Endpoint = clean(c.Endpoint)
		p.OSSFS = &c
	}
	if p.SSHFS != nil && strings.ContainsAny(p.SSHFS.Host, "@/?#") {
		c := *p.SSHFS
		c.Host = ""
		p.SSHFS = &c
	}
	return p
}

func visibleStorage(a actor, profiles []protocol.StorageProfile) []protocol.StorageProfile {
	out := profiles[:0]
	for _, p := range profiles {
		if a.projects[p.Project] {
			out = append(out, publicStorageProfile(p))
		}
	}
	return out
}

// catalog preserves the four individual directory endpoints' visibility while
// authenticating once and reading one snapshot under the existing server lock.
func (s *Server) catalog(w http.ResponseWriter, r *http.Request, a actor) error {
	objects, err := listKinds(s.store.db, s.inventoryKinds("node", "sandbox", "operation", "storage", "managed-process", "sandbox-shares", "revoked-member", "egress-session")...)
	if err != nil {
		return err
	}
	nodes, err := s.visibleNodes(a, objects)
	if err != nil {
		return err
	}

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
	online, err := (creatorPolicy{s}).onlineCreators(a, objects)
	if err != nil {
		return err
	}
	out := protocol.Catalog{OnlineCreatorIDs: online, Nodes: nodes, Sandboxes: sandboxes, Operations: []protocol.Operation{}, Storage: visibleStorage(a, storage)}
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
