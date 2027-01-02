package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// revocationBroker wakes long-polling node event watchers immediately after any
// control transaction commits grant/link revocations. It uses its own mutex so
// waiting HTTP requests never hold Server.mu.
type revocationBroker struct {
	mu         sync.Mutex
	seq        uint64
	ch         chan struct{}
	closed     bool
	pendingTx  map[*storeTx]bool
	pendingSSH map[*storeTx]map[sshNode]bool
	ssh        map[sshNode]*sshCursor
}

// SSH changes are hints, scoped independently of the global revocation
// sequence. Keep one cursor per node, never keys, subjects or event history.
type sshNode struct{ project, id string }
type sshCursor struct {
	seq uint64
	ch  chan struct{}
}

func (s *Server) markSSHChange(tx *storeTx, box protocol.Sandbox) {
	if box.Desired != "running" || box.Observed != "running" || box.Readiness != "ready" || box.BootID == "" || box.AccessRevoked {
		return
	}
	b := &s.revocations
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pendingSSH == nil {
		b.pendingSSH = make(map[*storeTx]map[sshNode]bool)
	}
	if b.pendingSSH[tx] == nil {
		b.pendingSSH[tx] = make(map[sshNode]bool)
	}
	b.pendingSSH[tx][sshNode{s.projectOf(box.Project), box.NodeID}] = true
}

func (b *revocationBroker) sshCursorLocked(node sshNode) *sshCursor {
	if b.ssh == nil {
		b.ssh = make(map[sshNode]*sshCursor)
	}
	if b.ssh[node] == nil {
		b.ssh[node] = &sshCursor{ch: make(chan struct{})}
	}
	return b.ssh[node]
}

func (b *revocationBroker) sshSnapshot(node sshNode) (uint64, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.sshCursorLocked(node)
	return c.seq, c.ch
}

func (b *revocationBroker) initLocked() {
	if b.ch == nil {
		b.ch = make(chan struct{})
	}
}

func (b *revocationBroker) MarkTx(tx *storeTx) {
	b.mu.Lock()
	if b.pendingTx == nil {
		b.pendingTx = map[*storeTx]bool{}
	}
	b.pendingTx[tx] = true
	b.mu.Unlock()
}

func (b *revocationBroker) ClearTx(tx *storeTx) {
	b.mu.Lock()
	delete(b.pendingTx, tx)
	delete(b.pendingSSH, tx)
	b.mu.Unlock()
}

func (b *revocationBroker) CommitTx(tx *storeTx) {
	b.mu.Lock()
	shouldBroadcast := b.pendingTx[tx]
	delete(b.pendingTx, tx)
	targets := b.pendingSSH[tx]
	delete(b.pendingSSH, tx)
	if !b.closed {
		for node := range targets {
			c := b.sshCursorLocked(node)
			c.seq++
			close(c.ch)
			c.ch = make(chan struct{})
		}
	}
	if !shouldBroadcast || b.closed {
		b.mu.Unlock()
		return
	}
	b.seq++
	if b.ch != nil {
		close(b.ch)
	}
	b.ch = make(chan struct{})
	b.mu.Unlock()
}

func (b *revocationBroker) Broadcast() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.seq++
	if b.ch != nil {
		close(b.ch)
	}
	b.ch = make(chan struct{})
}

func (b *revocationBroker) Snapshot() (uint64, <-chan struct{}, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	return b.seq, b.ch, b.closed
}

func (b *revocationBroker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	if b.ch != nil {
		close(b.ch)
	}
}

func (s *Server) revokeGrant(tx *storeTx, id string) error {
	if err := put(tx, "revoked-grant", id, id); err != nil {
		return err
	}
	s.revocations.MarkTx(tx)
	return nil
}

// loadGrantsByID fetches only the specific grant records referenced by
// revoked-grant IDs via the (kind, id) primary key, avoiding full-table grant
// scans and decoding of historical non-revoked grants.
func loadGrantsByID(q querier, ids []string) (map[string]protocol.Grant, error) {
	grantsByID := make(map[string]protocol.Grant, len(ids))
	const batchSize = 200
	for start := 0; start < len(ids); start += batchSize {
		end := min(start+batchSize, len(ids))
		batch := ids[start:end]
		placeholders := make([]string, len(batch))
		args := make([]any, len(batch))
		for i, id := range batch {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			args[i] = id
		}
		rows, err := q.Query("SELECT id, data FROM objects WHERE kind='grant' AND id IN ("+strings.Join(placeholders, ",")+")", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				_ = rows.Close()
				return nil, err
			}
			var g protocol.Grant
			if err := json.Unmarshal(raw, &g); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("invalid persisted grant %s: %w", id, err)
			}
			grantsByID[g.ID] = g
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return grantsByID, nil
}

// nodeRevokedGrants filters persisted revocation IDs strictly to active
// (non-expired) grants belonging to the calling node and project. When there
// are no revoked-grant entries, it returns immediately with zero grant reads;
// otherwise it loads only the referenced grant IDs by primary key.
func (s *Server) nodeRevokedGrants(q querier, a actor, objects []storedObject, nodeSandboxes map[string]protocol.Sandbox) ([]string, error) {
	revokedIDs, err := decodeKind[string](objects, "revoked-grant")
	if err != nil {
		return nil, err
	}
	if len(revokedIDs) == 0 {
		return []string{}, nil
	}
	grantsByID, err := loadGrantsByID(q, revokedIDs)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := make([]string, 0, len(revokedIDs))
	for _, id := range revokedIDs {
		g, ok := grantsByID[id]
		if !ok {
			continue
		}
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			continue
		}
		project := g.Project
		if project == "" && g.TargetSandboxID != "" {
			if sb, ok := nodeSandboxes[g.TargetSandboxID]; ok {
				project = sb.Project
			}
		}
		if !s.inProject(a, project) {
			continue
		}
		belongsToNode := g.TargetNodeID == a.node.ID || g.SourceNodeID == a.node.ID
		if !belongsToNode && g.TargetNodeID == "" && g.SourceNodeID == "" && g.TargetSandboxID != "" {
			_, belongsToNode = nodeSandboxes[g.TargetSandboxID]
		}
		if !belongsToNode {
			continue
		}
		out = append(out, id)
	}
	return out, nil
}

func isNodeAuthOrLeaseError(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status >= 400 && ae.status < 500
}

// Only clients supplying ssh_after opt into the optional cursor. Older
// controls ignore the query parameter and older agents retain the original wire format.
type nodeEvents struct {
	protocol.NodeEvents
	SSHSeq *uint64 `json:"ssh_seq,omitempty"`
}

// serveNodeEvents implements GET /v1/nodes/self/events?after=SEQ&timeout_ms=MS
// without holding Server.mu while waiting. On any revocation commit, waiting
// nodes wake immediately and receive node/project-scoped live revocations.
func (s *Server) serveNodeEvents(w http.ResponseWriter, r *http.Request, a actor) {
	var after uint64
	if raw := r.URL.Query().Get("after"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeError(w, fail(400, "invalid_request", "invalid event sequence"))
			return
		}
		after = v
	}
	sshAfter, wantsSSH := uint64(0), r.URL.Query().Has("ssh_after")
	if wantsSSH {
		v, err := strconv.ParseUint(r.URL.Query().Get("ssh_after"), 10, 64)
		if err != nil {
			writeError(w, fail(400, "invalid_request", "invalid SSH event sequence"))
			return
		}
		sshAfter = v
	}
	timeout := 20 * time.Second
	if raw := r.URL.Query().Get("timeout_ms"); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil || ms < 50 || ms > 25000 {
			writeError(w, fail(400, "invalid_request", "timeout_ms must be 50..25000"))
			return
		}
		timeout = time.Duration(ms) * time.Millisecond
	}

	buildEventsLocked := func(nodeActor actor, seq uint64) (protocol.NodeEvents, error) {
		objects, err := listKinds(s.store.db, "sandbox", "revoked-grant", "link")
		if err != nil {
			return protocol.NodeEvents{}, databaseUnavailable()
		}
		sandboxes, err := decodeKind[protocol.Sandbox](objects, "sandbox")
		if err != nil {
			return protocol.NodeEvents{}, databaseUnavailable()
		}
		nodeSandboxes := make(map[string]protocol.Sandbox)
		var revokedSandboxes []string
		for _, b := range sandboxes {
			if s.inProject(nodeActor, b.Project) && b.NodeID == nodeActor.node.ID {
				nodeSandboxes[b.ID] = b
				if b.WorkDiskPolicy == protocol.Ephemeral && b.AccessRevoked && b.LeasePhase == protocol.LeaseTearingDown {
					revokedSandboxes = append(revokedSandboxes, b.ID)
				}
			}
		}
		revokedGrants, err := s.nodeRevokedGrants(s.store.db, nodeActor, objects, nodeSandboxes)
		if err != nil {
			return protocol.NodeEvents{}, databaseUnavailable()
		}
		links, err := decodeKind[protocol.Link](objects, "link")
		if err != nil {
			return protocol.NodeEvents{}, databaseUnavailable()
		}
		var revokedLinks []string
		for _, l := range links {
			if !l.Revoked || !s.inProject(nodeActor, l.Project) {
				continue
			}
			if _, ok := nodeSandboxes[l.SourceSandboxID]; ok {
				revokedLinks = append(revokedLinks, l.ID)
			} else if _, ok := nodeSandboxes[l.TargetSandboxID]; ok {
				revokedLinks = append(revokedLinks, l.ID)
			}
		}
		rev, err := policyRevision(s.store.db)
		if err != nil {
			return protocol.NodeEvents{}, databaseUnavailable()
		}
		return protocol.NodeEvents{
			Seq:              seq,
			PolicyRevision:   rev,
			RevokedGrants:    revokedGrants,
			RevokedSandboxes: revokedSandboxes,
			RevokedLinks:     revokedLinks,
		}, nil
	}

	// Reauthorize and sample both cursors under Server.mu, including on
	// timeout. A commit racing the timer cannot advance an unseen cursor.
	var waitCh, sshCh <-chan struct{}
	readEvents := func(waited bool) (nodeEvents, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		cur := a
		ev := nodeEvents{NodeEvents: protocol.NodeEvents{Seq: after}}
		err := s.authorizeIdentity(r, &cur, "")
		if err == nil {
			instance, epoch := leaseRequestProof(r)
			_, err = s.checkNodeLease(*cur.node, instance, epoch)
		}
		if err != nil {
			if waited && isNodeAuthOrLeaseError(err) {
				// Fail closed with no tenant data after lease or identity loss.
				ev.StopStreams = true
				return ev, nil
			}
			return ev, err
		}
		seq, ch, closed := s.revocations.Snapshot()
		if closed {
			return ev, nil
		}
		if wantsSSH && s.online(*cur.node) {
			current, changed := s.revocations.sshSnapshot(sshNode{cur.project, cur.node.ID})
			sshCh = changed
			if current != sshAfter {
				ev.SSHSeq = &current
			}
		}
		if seq != after {
			// A lower sequence also requires a snapshot after a restart.
			ev.NodeEvents, err = buildEventsLocked(cur, seq)
		} else if ev.SSHSeq == nil && !waited {
			waitCh = ch
		}
		return ev, err
	}
	ev, err := readEvents(false)
	if err == nil && waitCh != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-waitCh:
		case <-sshCh:
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		ev, err = readEvents(true)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	write(w, http.StatusOK, ev)
}
