package control

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type meteringAdjustmentRequest struct {
	IdempotencyKey string              `json:"idempotency_key,omitempty"`
	Subject        string              `json:"subject,omitempty"`
	SandboxID      string              `json:"sandbox_id,omitempty"`
	NodeID         string              `json:"node_id,omitempty"`
	MetricKind     protocol.MetricKind `json:"metric_kind"`
	Delta          int64               `json:"delta"`
	WindowStart    *time.Time          `json:"window_start,omitempty"`
	WindowEnd      *time.Time          `json:"window_end,omitempty"`
	Reason         string              `json:"reason,omitempty"`
}

func (m *ledgerMetering) HandleMeteringRoute(w http.ResponseWriter, r *http.Request, a actor) (bool, error) {
	switch r.URL.Path {
	case "/v1/metering/relay-reports":
		if r.Method != http.MethodPost {
			return true, fail(405, "method", "unsupported method")
		}
		if !a.relayReporter {
			return true, fail(403, "forbidden", "relay credential required")
		}
		return true, m.handleRelayReport(w, r)
	case "/v1/metering/summary":
		if r.Method != http.MethodGet {
			return true, fail(405, "method", "unsupported method")
		}
		if err := requireMeteringUser(a); err != nil {
			return true, err
		}
		return true, m.handleSummary(w, r, a)
	case "/v1/metering/ledger":
		if r.Method != http.MethodGet {
			return true, fail(405, "method", "unsupported method")
		}
		if err := requireMeteringUser(a); err != nil {
			return true, err
		}
		return true, m.handleLedger(w, r, a)
	case "/v1/metering/adjustments":
		if r.Method != http.MethodPost {
			return true, fail(405, "method", "unsupported method")
		}
		if err := requireMeteringUser(a); err != nil {
			return true, err
		}
		if err := requireOwner(a); err != nil {
			return true, err
		}
		return true, m.handleAdjustment(w, r, a)
	default:
		return false, nil
	}
}

func requireMeteringUser(a actor) error {
	if a.relayReporter || a.node != nil || a.subject == "" || a.project == "" || a.role == "" {
		return fail(403, "forbidden", "project membership required")
	}
	return nil
}

func parseTimeParam(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fail(400, "invalid_request", "timestamps must use RFC3339 format")
}

// ceilUnixMilli rounds a timestamp with sub-millisecond nanoseconds upward to
// the next millisecond so millisecond-granularity lower-bound queries never
// include entries recorded strictly before from.
func ceilUnixMilli(t time.Time) int64 {
	u := t.UTC()
	ms := u.UnixMilli()
	if u.Nanosecond()%int(time.Millisecond) != 0 {
		return ms + 1
	}
	return ms
}

// authorizeSandboxRead restricts metering access strictly to project owners or
// the sandbox's own creator. View/use/manage collaborators cannot read usage.
func (m *ledgerMetering) authorizeSandboxRead(a actor, sandboxID string) error {
	if !protocol.ValidID(sandboxID) {
		return fail(400, "invalid_request", "valid sandbox ID required")
	}
	b, err := get[protocol.Sandbox](m.s.store.db, "sandbox", sandboxID)
	if err == nil {
		allowed, err := m.s.allowsProject(a, b.Project)
		if err != nil {
			return err
		}
		if !allowed || !canRead(a, b.Owner) {
			return fail(404, "not_found", "sandbox not found")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	rows, err := m.s.store.db.Query(sqlSelectSandboxLedgerSubjects, a.project, sandboxID)
	if err != nil {
		return databaseUnavailable()
	}
	defer rows.Close()
	found := false
	allOwnedByActor := true
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return databaseUnavailable()
		}
		found = true
		if sub != a.subject {
			allOwnedByActor = false
		}
	}
	if err := rows.Err(); err != nil {
		return databaseUnavailable()
	}
	if !found || (a.role != "owner" && !allOwnedByActor) {
		return fail(404, "not_found", "sandbox not found")
	}
	return nil
}

func (m *ledgerMetering) handleSummary(w http.ResponseWriter, r *http.Request, a actor) error {
	q := r.URL.Query()
	scope := strings.TrimSpace(q.Get("scope"))
	scopeID := strings.TrimSpace(q.Get("scope_id"))
	if scope == "" {
		if a.role == "owner" {
			scope = "project"
		} else {
			scope = "user"
		}
	}
	if !validMeteringScope(scope) {
		return fail(400, "invalid_request", "scope must be org, project, user or sandbox")
	}
	from, err := parseTimeParam(strings.TrimSpace(q.Get("from")))
	if err != nil {
		return err
	}
	to, err := parseTimeParam(strings.TrimSpace(q.Get("to")))
	if err != nil {
		return err
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		return fail(400, "invalid_request", "to must not precede from")
	}

	switch scope {
	case "project":
		if a.role != "owner" {
			return fail(403, "forbidden", "project owner required for project summary")
		}
		if scopeID == "" {
			scopeID = a.project
		}
		if scopeID != a.project {
			return fail(403, "forbidden", "wrong project")
		}
		allowed, err := m.s.allowsProject(a, scopeID)
		if err != nil {
			return err
		}
		if !allowed {
			return fail(403, "forbidden", "wrong project")
		}
	case "user":
		if scopeID == "" {
			scopeID = a.subject
		}
		if a.role != "owner" && scopeID != a.subject {
			return fail(403, "forbidden", "cannot inspect another member's usage")
		}
	case "sandbox":
		if scopeID == "" {
			return fail(400, "invalid_request", "scope_id is required for sandbox scope")
		}
		if err := m.authorizeSandboxRead(a, scopeID); err != nil {
			return err
		}
	case "org":
		if a.role != "owner" {
			return fail(403, "forbidden", "project owner required for organization summary")
		}
		if a.orgID == "" {
			return fail(403, "forbidden", "organization scope unavailable")
		}
		if scopeID == "" {
			scopeID = a.orgID
		}
		if scopeID != a.orgID {
			return fail(403, "forbidden", "wrong organization")
		}
	}

	var totals metricTotals
	if from.IsZero() && to.IsZero() {
		balanceKey := scopeID
		switch scope {
		case "user":
			balanceKey = userBalanceScopeID(a.project, scopeID)
		case "org":
			balanceKey = orgProjectBalanceScopeID(a.orgID, a.project)
		}
		totals, err = readScopeBalances(m.s.store.db, scope, balanceKey)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) {
				return fail(500, "overflow", "metering totals overflow")
			}
			return databaseUnavailable()
		}
	} else {
		totals, err = m.aggregateLedgerTotals(a.project, scope, scopeID, from, to)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) {
				return fail(500, "overflow", "metering totals overflow")
			}
			return databaseUnavailable()
		}
	}
	write(w, 200, buildMeteringSummary(scope, scopeID, from, to, totals))
	return nil
}

func (m *ledgerMetering) aggregateLedgerTotals(projectID, scope, scopeID string, from, to time.Time) (metricTotals, error) {
	where := []string{"project_id=$1"}
	args := []any{projectID}
	addCond := func(clause string, val any) {
		args = append(args, val)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	switch scope {
	case "project":
	case "user":
		addCond("subject=$%d", scopeID)
	case "sandbox":
		addCond("sandbox_id=$%d", scopeID)
	case "org":
		addCond("org_id=$%d", scopeID)
	}
	if !from.IsZero() {
		addCond("recorded_at>=$%d", ceilUnixMilli(from))
	}
	if !to.IsZero() {
		addCond("recorded_at<=$%d", to.UTC().UnixMilli())
	}
	query := "SELECT metric_kind,delta FROM metering_ledger WHERE " + strings.Join(where, " AND ")
	rows, err := m.s.store.db.Query(query, args...)
	if err != nil {
		return metricTotals{}, err
	}
	defer rows.Close()
	var totals metricTotals
	for rows.Next() {
		var kind string
		var delta int64
		if err := rows.Scan(&kind, &delta); err != nil {
			return metricTotals{}, err
		}
		if !validMetricKind(protocol.MetricKind(kind)) {
			continue
		}
		if err := totals.add(protocol.MetricKind(kind), delta); err != nil {
			return metricTotals{}, err
		}
	}
	return totals, rows.Err()
}

func (m *ledgerMetering) handleLedger(w http.ResponseWriter, r *http.Request, a actor) error {
	q := r.URL.Query()
	subject := strings.TrimSpace(q.Get("subject"))
	sandboxID := strings.TrimSpace(q.Get("sandbox_id"))
	metricRaw := strings.TrimSpace(q.Get("metric_kind"))
	from, err := parseTimeParam(strings.TrimSpace(q.Get("from")))
	if err != nil {
		return err
	}
	to, err := parseTimeParam(strings.TrimSpace(q.Get("to")))
	if err != nil {
		return err
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		return fail(400, "invalid_request", "to must not precede from")
	}
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			return fail(400, "invalid_request", "limit must be between 1 and 1000")
		}
		limit = n
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return fail(400, "invalid_request", "offset must be non-negative")
		}
		offset = n
	}
	if metricRaw != "" && !validMetricKind(protocol.MetricKind(metricRaw)) {
		return fail(400, "invalid_request", "invalid metric_kind")
	}
	if sandboxID != "" {
		if err := m.authorizeSandboxRead(a, sandboxID); err != nil {
			return err
		}
	}
	if a.role != "owner" {
		if subject != "" && subject != a.subject {
			return fail(403, "forbidden", "cannot inspect another member's ledger")
		}
		subject = a.subject
	}

	where := []string{"project_id=$1"}
	args := []any{a.project}
	addCond := func(clause string, val any) {
		args = append(args, val)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if subject != "" {
		addCond("subject=$%d", subject)
	}
	if sandboxID != "" {
		addCond("sandbox_id=$%d", sandboxID)
	}
	if metricRaw != "" {
		addCond("metric_kind=$%d", metricRaw)
	}
	if !from.IsZero() {
		addCond("recorded_at>=$%d", ceilUnixMilli(from))
	}
	if !to.IsZero() {
		addCond("recorded_at<=$%d", to.UTC().UnixMilli())
	}
	args = append(args, limit, offset)
	query := fmt.Sprintf(
		"SELECT entry_id,idem_key,org_id,project_id,subject,sandbox_id,node_id,metric_kind,source,delta,window_start,window_end,recorded_at FROM metering_ledger WHERE %s ORDER BY recorded_at DESC, entry_id DESC LIMIT $%d OFFSET $%d",
		strings.Join(where, " AND "),
		len(args)-1,
		len(args),
	)
	rows, err := m.s.store.db.Query(query, args...)
	if err != nil {
		return databaseUnavailable()
	}
	defer rows.Close()
	entries := make([]protocol.MeteringLedgerEntry, 0)
	for rows.Next() {
		entry, err := scanLedgerEntry(rows.Scan)
		if err != nil {
			return databaseUnavailable()
		}
		if a.role != "owner" {
			entry.IdempotencyKey = ""
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return databaseUnavailable()
	}
	write(w, 200, entries)
	return nil
}

func (m *ledgerMetering) handleAdjustment(w http.ResponseWriter, r *http.Request, a actor) error {
	var req meteringAdjustmentRequest
	if err := read(r, &req); err != nil {
		return err
	}
	headerKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	bodyKey := strings.TrimSpace(req.IdempotencyKey)
	if headerKey != "" && bodyKey != "" && headerKey != bodyKey {
		return fail(400, "invalid_request", "conflicting idempotency key")
	}
	key := bodyKey
	if key == "" {
		key = headerKey
	}
	if len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
		return fail(400, "invalid_request", "idempotency_key of 8-128 bytes required")
	}
	if !validMetricKind(req.MetricKind) {
		return fail(400, "invalid_request", "valid metric_kind required")
	}
	if req.Delta == 0 {
		return fail(400, "invalid_request", "non-zero integer delta required")
	}
	if mag, _ := absUint64(req.Delta); mag > uint64(maxAdjustmentAbsDelta(req.MetricKind)) {
		return fail(400, "invalid_request", "adjustment delta exceeds allowed limit")
	}
	if len(req.Reason) > 256 || strings.ContainsAny(req.Reason, "\r\n\x00") {
		return fail(400, "invalid_request", "invalid adjustment reason")
	}
	subject := strings.TrimSpace(req.Subject)
	nodeID := strings.TrimSpace(req.NodeID)
	orgID := a.orgID
	if req.SandboxID != "" {
		if !protocol.ValidID(req.SandboxID) {
			return fail(400, "invalid_request", "valid sandbox_id required")
		}
		b, err := get[protocol.Sandbox](m.s.store.db, "sandbox", req.SandboxID)
		if errors.Is(err, sql.ErrNoRows) {
			return fail(404, "not_found", "sandbox not found")
		}
		if err != nil {
			return databaseUnavailable()
		}
		allowed, err := m.s.allowsProject(a, b.Project)
		if err != nil {
			return err
		}
		if !allowed {
			return fail(404, "not_found", "sandbox not found")
		}
		if subject != "" && subject != b.Owner {
			return fail(400, "invalid_request", "subject does not match sandbox owner")
		}
		if nodeID != "" && nodeID != b.NodeID {
			return fail(400, "invalid_request", "node_id does not match sandbox node")
		}
		subject = b.Owner
		nodeID = b.NodeID
		if orgID == "" {
			orgID = b.OrgID
		}
	}
	if nodeID != "" {
		if !protocol.ValidID(nodeID) {
			return fail(400, "invalid_request", "invalid node_id")
		}
		n, err := get[protocol.Node](m.s.store.db, "node", nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return fail(404, "not_found", "node not found")
		}
		if err != nil {
			return databaseUnavailable()
		}
		if !m.s.inProject(a, n.Project) {
			return fail(404, "not_found", "node not found")
		}
	}
	if subject == "" {
		subject = a.subject
	}
	if len(subject) > 1024 || strings.ContainsAny(subject, "\r\n\x00") {
		return fail(400, "invalid_request", "invalid subject")
	}
	memberRole, err := m.s.tenant.MemberRole(m.s.store.db, a.project, subject)
	if err != nil {
		return err
	}
	if memberRole == "" {
		return fail(400, "invalid_request", "subject must be an active member of the current project")
	}
	now := m.s.now().UTC()
	winStart, winEnd := now, now
	if req.WindowStart != nil {
		winStart = req.WindowStart.UTC()
	}
	if req.WindowEnd != nil {
		winEnd = req.WindowEnd.UTC()
	}
	if winEnd.Before(winStart) {
		return fail(400, "invalid_request", "window_end must not precede window_start")
	}

	idemKey := "adj:" + a.project + ":" + key
	candidate := protocol.MeteringLedgerEntry{
		IdempotencyKey: idemKey,
		OrgID:          orgID,
		ProjectID:      a.project,
		Subject:        subject,
		SandboxID:      req.SandboxID,
		NodeID:         nodeID,
		MetricKind:     req.MetricKind,
		Delta:          req.Delta,
		WindowStart:    winStart,
		WindowEnd:      winEnd,
		Source:         "adjustment",
		RecordedAt:     now,
	}

	var stored protocol.MeteringLedgerEntry
	var inserted bool
	err = m.s.tx(func(tx *storeTx) error {
		var err error
		stored, inserted, err = appendMeteringEntry(tx, candidate)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) || errors.Is(err, errMeteringAdjustmentBound) {
				return fail(409, "overflow", "adjustment exceeds safe balance headroom")
			}
			return err
		}
		if !inserted {
			if stored.ProjectID != candidate.ProjectID ||
				stored.Subject != candidate.Subject ||
				stored.SandboxID != candidate.SandboxID ||
				stored.MetricKind != candidate.MetricKind ||
				stored.Delta != candidate.Delta {
				return fail(409, "idempotency_conflict", "idempotency key was used for a different adjustment")
			}
			return nil
		}
		target := stored.EntryID
		if req.Reason != "" {
			target = stored.EntryID + ":" + req.Reason
		}
		return m.s.audit(tx, a.subject, "metering.adjustment", target)
	})
	if err != nil {
		return err
	}
	status := http.StatusCreated
	if !inserted {
		status = http.StatusOK
	}
	write(w, status, stored)
	return nil
}

type relayBinding struct {
	sandbox, project, host string
	generation             int64
}

func (m *ledgerMetering) checkRelayProject(project string) error {
	active, err := m.s.tenant.ProjectActive(m.s.store.db, project)
	if err != nil {
		return databaseUnavailable()
	}
	if !active {
		return fail(409, "relay_attribution", "project is disabled")
	}
	return nil
}

const relayIssueSQL = "SELECT MIN(time) FROM audit WHERE action='connection.issue' AND target=$1"

// Direct terminal renewal overwrites IssuedAt but keeps the original grant ID.
// All three stores persist audit.time as RFC3339Nano text. NullString also
// handles a NULL aggregate and drivers returning byte slices.
func relayIssuedAt(q querier, g protocol.Grant) (time.Time, error) {
	var original sql.NullString
	if err := q.QueryRow(relayIssueSQL, g.ID).Scan(&original); err != nil {
		return time.Time{}, databaseUnavailable()
	}
	if original.Valid {
		first, err := time.Parse(time.RFC3339Nano, original.String)
		if err == nil && first.UnixMilli() > 0 && first.Before(g.IssuedAt) {
			return first, nil
		}
	}
	return g.IssuedAt, nil
}

// DERP identifies a peer, not an individual stream. Every overlapping grant
// must agree on the local sandbox, even if revoked. Only live intervals count.
func (m *ledgerMetering) relayPeerGrant(req protocol.RelayUsageReport) (relayBinding, error) {
	objects, err := listKinds(m.s.store.db, "node", "grant", "revoked-grant")
	if err != nil {
		return relayBinding{}, databaseUnavailable()
	}
	nodes, err := decodeKind[protocol.Node](objects, "node")
	if err != nil {
		return relayBinding{}, databaseUnavailable()
	}
	grants, err := decodeKind[protocol.Grant](objects, "grant")
	if err != nil {
		return relayBinding{}, databaseUnavailable()
	}
	revoked := make(map[string]bool)
	for _, obj := range objects {
		if obj.kind == "revoked-grant" {
			revoked[obj.id] = true
		}
	}
	conflict := fail(409, "relay_attribution", "relay window has no unique sandbox binding")
	var nodeID, project string
	for _, n := range nodes {
		if n.PeerKey == req.PeerKey {
			if nodeID != "" || n.Revoked || !protocol.ValidID(n.ID) {
				return relayBinding{}, conflict
			}
			nodeID, project = n.ID, m.s.projectOf(n.Project)
			if err := m.checkRelayProject(project); err != nil {
				return relayBinding{}, err
			}
		}
	}

	type interval struct{ start, end int64 }
	var spans []interval
	var match relayBinding
	var sawRevoked bool
	start, end := req.WindowStart.UnixMilli(), req.WindowEnd.UnixMilli()
	for _, g := range grants {
		source := g.SourcePeerKey == req.PeerKey
		target := nodeID != "" && g.TargetNodeID == nodeID
		if (!source && !target) || g.ExpiresAt.UnixMilli() <= start {
			continue
		}
		issued := g.IssuedAt
		if (g.Action == "exec" || g.Action == "port-forward" || g.ValidSSHScope()) && g.SourceNodeID == "" && issued.UnixMilli() > start {
			issued, err = relayIssuedAt(m.s.store.db, g)
			if err != nil {
				return relayBinding{}, err
			}
		}
		if issued.UnixMilli() >= end {
			continue
		}
		bound := relayBinding{g.TargetSandboxID, m.s.projectOf(g.Project), g.TargetNodeID, g.TargetGeneration}
		if (g.Action != "exec" && g.Action != "connect" && g.Action != "egress" && g.Action != "port-forward" && !g.ValidSSHScope()) ||
			!protocol.ValidID(g.TargetSandboxID) || !protocol.ValidID(g.TargetNodeID) || g.TargetGeneration < 1 ||
			(source && g.SourceNodeID != nodeID) || (nodeID != "" && bound.project != project) {
			return relayBinding{}, conflict
		}
		if g.SourceSandboxID != "" || g.LinkID != "" {
			if g.Action != "connect" || !protocol.ValidID(g.SourceNodeID) || !protocol.ValidID(g.SourceSandboxID) || g.SourceGeneration < 1 ||
				(source && target && (g.SourceSandboxID != g.TargetSandboxID || g.SourceGeneration != g.TargetGeneration)) {
				return relayBinding{}, conflict
			}
			if source {
				bound.sandbox, bound.host, bound.generation = g.SourceSandboxID, g.SourceNodeID, g.SourceGeneration
			}
		} else if g.Action == "egress" {
			// The egress target is the creator daemon. Compute lives on the source.
			if !protocol.ValidID(g.SourceNodeID) {
				return relayBinding{}, conflict
			}
			bound.host = g.SourceNodeID
		}
		if match.sandbox == "" {
			if err := m.checkRelayProject(bound.project); err != nil {
				return relayBinding{}, err
			}
			match = bound
		} else if match != bound {
			return relayBinding{}, conflict
		}
		if revoked[g.ID] {
			sawRevoked = true
			continue
		}
		spans = append(spans, interval{issued.UnixMilli(), g.ExpiresAt.UnixMilli()})
	}

	// Extend coverage from the left edge without bridging even a 1 ms gap.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	covered := start
	for _, span := range spans {
		if span.start > covered {
			break
		}
		covered = max(covered, span.end)
		if covered >= end {
			return match, nil
		}
	}
	if sawRevoked {
		return relayBinding{}, conflict
	}
	return relayBinding{}, fail(404, "not_found", "no covering relay grant")
}

// Preserve the original request identity, including an omitted sandbox ID.
// The ledger alone only retains the resolved sandbox and the direction sum.
type relayReportIdem struct {
	SandboxID     string `json:"sandbox_id"`
	PeerKey       string `json:"peer_key"`
	BytesUp       int64  `json:"bytes_up"`
	BytesDown     int64  `json:"bytes_down"`
	WindowStartMS int64  `json:"window_start_ms"`
	WindowEndMS   int64  `json:"window_end_ms"`
}

func (want relayReportIdem) check(q querier, id string, existing protocol.MeteringLedgerEntry) error {
	saved, err := get[relayReportIdem](q, "relay-report-idem", id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	// Pre-fingerprint rows can only be compared on their persisted fields.
	if (err == nil && saved != want) || existing.Source != "relay_report" || existing.MetricKind != protocol.MetricRelayBytes ||
		(want.SandboxID != "" && existing.SandboxID != want.SandboxID) || existing.Delta != want.BytesUp+want.BytesDown ||
		existing.WindowStart.UnixMilli() != want.WindowStartMS || existing.WindowEnd.UnixMilli() != want.WindowEndMS {
		return fail(409, "idempotency_conflict", "report_id was used for a different relay usage report")
	}
	return nil
}

func (m *ledgerMetering) handleRelayReport(w http.ResponseWriter, r *http.Request) error {
	var req protocol.RelayUsageReport
	if err := read(r, &req); err != nil {
		return err
	}
	if req.ReportID == "" || len(req.ReportID) > 256 || strings.ContainsAny(req.ReportID, " \t\r\n\x00") {
		return fail(400, "invalid_request", "valid report_id required")
	}
	if req.RelayID == "" || len(req.RelayID) > 255 || strings.ContainsAny(req.RelayID, "\r\n\x00") {
		return fail(400, "invalid_request", "valid relay_id required")
	}
	if len(req.PeerKey) > 512 || strings.ContainsAny(req.PeerKey, "\r\n\x00") {
		return fail(400, "invalid_request", "invalid peer_key")
	}
	if req.SandboxID == "" && !transport.ValidPeerKey(req.PeerKey) {
		return fail(400, "invalid_request", "valid peer_key or sandbox_id required")
	}
	if req.SandboxID != "" && !protocol.ValidID(req.SandboxID) {
		return fail(400, "invalid_request", "valid sandbox_id required")
	}
	if req.BytesUp < 0 || req.BytesDown < 0 {
		return fail(400, "invalid_request", "relay byte counts must be non-negative")
	}
	totalBytes, err := checkedAddInt64(req.BytesUp, req.BytesDown)
	if err != nil || totalBytes <= 0 || totalBytes > maxRelayBytesPerWindow {
		return fail(400, "invalid_request", "positive relay byte count within per-window limit required")
	}
	now := m.s.now().UTC()
	if req.WindowStart.IsZero() || req.WindowEnd.IsZero() {
		return fail(400, "invalid_request", "window_start and window_end are required")
	}
	winStart, winEnd := req.WindowStart.UTC(), req.WindowEnd.UTC()
	nowMS := now.UnixMilli()
	winStartMS := winStart.UnixMilli()
	winEndMS := winEnd.UnixMilli()
	maxWindowMS := int64(maxRelayWindowDuration / time.Millisecond)
	if winStartMS <= 0 || winEndMS <= 0 {
		return fail(400, "invalid_request", "positive window_start and window_end required")
	}
	if winStartMS >= winEndMS {
		return fail(400, "invalid_request", "window_end must strictly follow window_start")
	}
	if winEndMS > nowMS {
		return fail(400, "invalid_request", "window_end must not be in the future")
	}
	if winEndMS-winStartMS > maxWindowMS {
		return fail(400, "invalid_request", "relay report window exceeds maximum duration")
	}
	idemKey := "relay:" + req.ReportID + ":total"
	fingerprint := relayReportIdem{
		SandboxID: req.SandboxID, PeerKey: req.PeerKey, BytesUp: req.BytesUp, BytesDown: req.BytesDown,
		WindowStartMS: winStartMS, WindowEndMS: winEndMS,
	}
	// A lost acknowledgement must remain recoverable after authorization,
	// sandbox state or the admission window changes.
	existing, found, err := getLedgerEntryByIdemKey(m.s.store.db, idemKey)
	if err != nil {
		return databaseUnavailable()
	}
	if found {
		if err := fingerprint.check(m.s.store.db, req.ReportID, existing); err != nil {
			return err
		}
		write(w, http.StatusOK, map[string]any{"accepted": true, "duplicate": true, "entry": existing})
		return nil
	}
	if winStartMS < nowMS-maxWindowMS {
		return fail(400, "invalid_request", "window_start exceeds maximum lookback window")
	}

	var binding relayBinding
	sandboxID := req.SandboxID
	if sandboxID == "" {
		binding, err = m.relayPeerGrant(req)
		if err != nil {
			return err
		}
		sandboxID = binding.sandbox
	}
	b, err := get[protocol.Sandbox](m.s.store.db, "sandbox", sandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	if err := m.checkRelayProject(m.s.projectOf(b.Project)); err != nil {
		return err
	}
	if binding.sandbox != "" && binding != (relayBinding{b.ID, m.s.projectOf(b.Project), b.NodeID, b.Generation}) {
		return fail(409, "relay_attribution", "relay grant no longer matches sandbox")
	}

	candidate := protocol.MeteringLedgerEntry{
		IdempotencyKey: idemKey,
		OrgID:          b.OrgID,
		ProjectID:      m.s.projectOf(b.Project),
		Subject:        b.Owner,
		SandboxID:      b.ID,
		NodeID:         b.NodeID,
		MetricKind:     protocol.MetricRelayBytes,
		Delta:          totalBytes,
		WindowStart:    time.UnixMilli(winStartMS).UTC(),
		WindowEnd:      time.UnixMilli(winEndMS).UTC(),
		Source:         "relay_report",
		RecordedAt:     time.UnixMilli(nowMS).UTC(),
	}

	var stored protocol.MeteringLedgerEntry
	var inserted bool
	err = m.s.tx(func(tx *storeTx) error {
		existing, found, err := getLedgerEntryByIdemKey(tx, idemKey)
		if err != nil {
			return err
		}
		if found {
			stored = existing
			return fingerprint.check(tx, req.ReportID, existing)
		}
		// Enforce bidirectional 24h window cap (blocks out-of-order reports) AND authoritative 24h receive cap.
		if err := checkRelayCumulativeCap(tx, sqlSelectSandboxRelayWindowDeltas, totalBytes,
			b.ID, string(protocol.MetricRelayBytes), "relay_report", winStartMS-maxWindowMS, winEndMS+maxWindowMS); err != nil {
			return err
		}
		if err := checkRelayCumulativeCap(tx, sqlSelectSandboxRelayRecordedDeltas, totalBytes,
			b.ID, string(protocol.MetricRelayBytes), "relay_report", nowMS-maxWindowMS); err != nil {
			return err
		}
		stored, inserted, err = appendMeteringEntry(tx, candidate)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) {
				return fail(409, "overflow", "relay report overflows accumulated balance")
			}
			return err
		}
		if !inserted {
			return fingerprint.check(tx, req.ReportID, stored)
		}
		return put(tx, "relay-report-idem", req.ReportID, fingerprint)
	})
	if err != nil {
		return err
	}
	status := http.StatusCreated
	if !inserted {
		status = http.StatusOK
	}
	write(w, status, map[string]any{"accepted": true, "duplicate": !inserted, "entry": stored})
	return nil
}

func checkRelayCumulativeCap(tx *storeTx, query string, incoming int64, args ...any) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	var cumulative int64
	for rows.Next() {
		var prev int64
		if err := rows.Scan(&prev); err != nil {
			_ = rows.Close()
			return err
		}
		cumulative, err = checkedAddInt64(cumulative, prev)
		if err != nil {
			_ = rows.Close()
			return fail(400, "invalid_request", "cumulative relay bytes for sandbox window exceed limit")
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	projected, err := checkedAddInt64(cumulative, incoming)
	if err != nil || projected > maxRelayBytesPerWindow {
		return fail(400, "invalid_request", "cumulative relay bytes for sandbox window exceed limit")
	}
	return nil
}
