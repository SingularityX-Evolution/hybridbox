package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type nodePools struct{ s *Server }

func init() {
	newWarmPoolTracker = func(_ context.Context, s *Server) (warmPoolTracker, error) { return nodePools{s}, nil }
}
func (nodePools) Close() error { return nil }

// The enclosing report transaction persists the validated status in the
// node object. Keeping one copy also makes revocation and project checks atomic.
func (nodePools) OnNodeStatus(_ *storeTx, n protocol.Node) error {
	if n.Status == nil || n.Status.WarmPool == nil {
		return nil
	}
	view := n.Status.WarmPool
	invalid := fail(http.StatusBadRequest, "invalid_status", "invalid warm pool report")
	if view.Validate() != nil || len(view.Buckets) > 1024 {
		return invalid
	}
	seen := map[protocol.WarmPoolBucket]bool{}
	for _, b := range view.Buckets {
		k := b.WarmPoolBucket
		k.Target = 0
		if seen[k] || b.Target > 1024 || b.DiskGiB > 1<<20 || b.Ready > b.Target || b.Warming > b.Target-b.Ready {
			return invalid
		}
		seen[k] = true
	}
	return nil
}

func (p nodePools) HandleWarmPoolRoute(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node != nil || (a.role != "owner" && a.role != "operator") {
		return fail(403, "forbidden", "operator role required")
	}
	if r.Method != http.MethodGet {
		return fail(405, "method", "unsupported method")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/nodes/"), "/warm-pool")
	missing := fail(404, "not_found", "node unavailable")
	if !protocol.ValidID(id) {
		return missing
	}
	n, err := get[protocol.Node](p.s.store.db, "node", id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if err != nil || n.ID != id || n.Revoked || p.s.projectOf(n.Project) != a.project || n.OrgID != "" && n.OrgID != a.orgID {
		return missing
	}
	view := protocol.WarmPoolStatus{Buckets: []protocol.WarmPoolBucketStatus{}}
	if n.Status != nil && n.Status.WarmPool != nil && p.OnNodeStatus(nil, n) == nil && n.Status.WarmPool.Buckets != nil {
		view = *n.Status.WarmPool
	}
	write(w, http.StatusOK, view)
	return nil
}
