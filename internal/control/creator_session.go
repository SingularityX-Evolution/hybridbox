package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coder/websocket"
)

// Ownership is process-local. A restarted controller cannot accidentally
// resurrect a stream from a recent database timestamp.
type creatorSession struct {
	instance string
	epoch    int64
	seen     time.Time
	status   egress.NodeStatus
	cancel   context.CancelFunc
}

func (s *Server) serveCreator(w http.ResponseWriter, r *http.Request, a actor, project string) {
	if a.node != nil || r.TLS == nil {
		writeError(w, egressDenied())
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 10)
	life, cancel := context.WithCancel(r.Context())
	stopServer := context.AfterFunc(s.creatorLife, cancel)
	defer stopServer()
	defer cancel()
	ctx, stop := context.WithTimeout(life, protocol.CreatorRegisterTimeout)
	defer stop()
	kind, raw, err := conn.Read(ctx)
	if err != nil || kind != websocket.MessageText {
		return
	}
	var req egress.Registration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		return
	}
	stream := &creatorSession{instance: req.InstanceID, cancel: cancel}
	if s.mu.LockContext(ctx) != nil {
		return
	}
	err = s.authorizeIdentity(r, &a, project)
	if err == nil && (a.role != "owner" && a.role != "operator" || s.identityPolicy.closed.Load()) {
		err = egressDenied()
	}
	if err == nil {
		err = (creatorPolicy{s}).registerNode(nil, r, a, req, stream)
	}
	s.mu.Unlock()
	var receipt protocol.CreatorReceipt
	if err != nil {
		receipt.Error = http.StatusServiceUnavailable
		var api *apiError
		if errors.As(err, &api) {
			receipt.Error = api.status
		}
	} else {
		defer s.disconnectCreator(req.NodeID, stream)
		receipt.Epoch = stream.epoch
		receipt.Status, _ = json.Marshal(stream.status)
	}
	data, _ := json.Marshal(receipt)
	if conn.Write(ctx, websocket.MessageText, data) != nil || err != nil {
		return
	}
	stop()
	conn.SetReadLimit(1)
	for {
		beat, done := context.WithTimeout(life, protocol.CreatorSessionTimeout)
		kind, raw, err = conn.Read(beat)
		if err != nil || kind != websocket.MessageBinary || len(raw) != 0 || time.Since(stream.seen) < 100*time.Millisecond {
			done()
			return
		}
		// Recheck the bearer and membership without holding the database lock
		// during network I/O. The lease epoch is never renewed by registration.
		current, authErr := s.authenticate(r.WithContext(beat))
		if authErr != nil || current.subject != a.subject || !s.refreshCreator(beat, r, current, a.project, req.NodeID, stream) {
			done()
			return
		}
		err = conn.Write(beat, websocket.MessageBinary, nil)
		done()
		if err != nil {
			return
		}
	}
}

func (s *Server) refreshCreator(ctx context.Context, r *http.Request, a actor, project, id string, c *creatorSession) bool {
	if s.mu.LockContext(ctx) != nil {
		return false
	}
	defer s.mu.Unlock()
	if s.creators[id] != c || time.Since(c.seen) >= protocol.CreatorSessionTimeout || s.authorizeIdentity(r, &a, project) != nil || a.project != project || (a.role != "operator" && a.role != "owner") {
		return false
	}
	n, err := get[protocol.Node](s.store.db, "node", id)
	if err != nil || n.Revoked || n.Owner != a.subject || n.Project != project {
		return false
	}
	// Only checkpoint inventory periodically. Grant checks use the in-memory
	// deadline and the persisted generation, never this timestamp alone.
	if s.now().Sub(n.LastSeen) >= 10*time.Second {
		n.LastSeen = s.now().UTC()
		if put(s.store.db, "node", id, n) != nil {
			return false
		}
	}
	c.seen = time.Now()
	return true
}

// Remove admission even if the store is down. Persist offline state and
// publish revocations only for grants belonging to this generation.
func (s *Server) disconnectCreator(id string, c *creatorSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.creators[id] != c {
		return
	}
	delete(s.creators, id)
	if s.identityPolicy.closed.Load() {
		return
	}
	_ = s.tx(func(tx *storeTx) error {
		lease, err := get[daemonLease](tx, "egress-session", id)
		if err != nil || !lease.Streaming || lease.Epoch != c.epoch || lease.InstanceID != c.instance {
			return err
		}
		n, err := get[protocol.Node](tx, "node", id)
		if err != nil {
			return err
		}
		n.Address = ""
		if err = put(tx, "node", id, n); err != nil {
			return err
		}
		grants, err := list[protocol.Grant](tx, "grant")
		if err != nil {
			return err
		}
		now := s.now()
		for _, g := range grants {
			if g.Action == "egress" && g.TargetNodeID == id && g.TargetLeaseEpoch == c.epoch && now.Before(g.ExpiresAt) {
				if err = s.revokeGrant(tx, g.ID); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
