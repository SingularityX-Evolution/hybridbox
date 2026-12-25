package control

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// revocationBroker wakes long-polling node event watchers immediately after any
// control transaction commits grant/link revocations. It uses its own mutex so
// waiting HTTP requests never hold Server.mu.
type revocationBroker struct {
	mu        sync.Mutex
	seq       uint64
	ch        chan struct{}
	closed    bool
	pendingTx map[*storeTx]bool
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
	b.mu.Unlock()
}

func (b *revocationBroker) CommitTx(tx *storeTx) {
	b.mu.Lock()
	shouldBroadcast := b.pendingTx[tx]
	delete(b.pendingTx, tx)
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

// serveNodeEvents implements GET /v1/nodes/self/events?after=SEQ&timeout_ms=MS
// without holding Server.mu while waiting. On any revocation commit, waiting
// nodes wake immediately and receive current revoked grant/link IDs.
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
	timeout := 20 * time.Second
	if raw := r.URL.Query().Get("timeout_ms"); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil || ms < 50 || ms > 25000 {
			writeError(w, fail(400, "invalid_request", "timeout_ms must be 50..25000"))
			return
		}
		timeout = time.Duration(ms) * time.Millisecond
	}

	readEvents := func(checkAuth bool) (protocol.NodeEvents, uint64, <-chan struct{}, bool, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if checkAuth {
			if err := s.authorizeIdentity(r, &a, ""); err != nil {
				return protocol.NodeEvents{}, 0, nil, false, err
			}
			instance, epoch := leaseRequestProof(r)
			if _, err := s.checkNodeLease(*a.node, instance, epoch); err != nil {
				return protocol.NodeEvents{}, 0, nil, false, err
			}
		}
		seq, waitCh, closed := s.revocations.Snapshot()
		if closed {
			return protocol.NodeEvents{Seq: seq}, seq, waitCh, true, nil
		}
		if seq <= after && checkAuth {
			// Nothing new yet; caller will wait without holding s.mu.
			return protocol.NodeEvents{Seq: seq}, seq, waitCh, false, nil
		}
		objects, err := listKinds(s.store.db, "revoked-grant", "link")
		if err != nil {
			return protocol.NodeEvents{}, 0, nil, false, databaseUnavailable()
		}
		revokedGrants, err := decodeKind[string](objects, "revoked-grant")
		if err != nil {
			return protocol.NodeEvents{}, 0, nil, false, databaseUnavailable()
		}
		links, err := decodeKind[protocol.Link](objects, "link")
		if err != nil {
			return protocol.NodeEvents{}, 0, nil, false, databaseUnavailable()
		}
		var revokedLinks []string
		for _, l := range links {
			if l.Revoked && s.inProject(a, l.Project) {
				revokedLinks = append(revokedLinks, l.ID)
			}
		}
		rev, err := policyRevision(s.store.db)
		if err != nil {
			return protocol.NodeEvents{}, 0, nil, false, databaseUnavailable()
		}
		return protocol.NodeEvents{
			Seq:            seq,
			PolicyRevision: rev,
			RevokedGrants:  revokedGrants,
			RevokedLinks:   revokedLinks,
		}, seq, waitCh, false, nil
	}

	ev, seq, waitCh, closed, err := readEvents(true)
	if err != nil {
		writeError(w, err)
		return
	}
	if closed || seq > after {
		write(w, http.StatusOK, ev)
		return
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waitCh:
		ev, _, _, _, err = readEvents(false)
		if err != nil {
			writeError(w, err)
			return
		}
		write(w, http.StatusOK, ev)
	case <-timer.C:
		curSeq, _, _ := s.revocations.Snapshot()
		write(w, http.StatusOK, protocol.NodeEvents{Seq: curSeq})
	case <-r.Context().Done():
	}
}
