package control

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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
		if !allowed {
			return fail(404, "not_found", "sandbox not found")
		}
		access, err := m.s.sandboxAccess(m.s.store.db, a, b)
		if err != nil {
			return err
		}
		if !access.View {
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
	if from.IsZero() && to.IsZero() && (scope == "project" || scope == "sandbox") {
		totals, err = readScopeBalances(m.s.store.db, scope, scopeID)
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
		addCond("recorded_at>=$%d", from.UTC().UnixMilli())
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
		if sandboxID == "" {
			subject = a.subject
		}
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
		addCond("recorded_at>=$%d", from.UTC().UnixMilli())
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
		if subject == "" {
			subject = b.Owner
		}
		if nodeID == "" {
			nodeID = b.NodeID
		}
		if orgID == "" {
			orgID = b.OrgID
		}
	}
	if subject == "" {
		subject = a.subject
	}
	if len(subject) > 1024 || strings.ContainsAny(subject, "\r\n\x00") {
		return fail(400, "invalid_request", "invalid subject")
	}
	if nodeID != "" && !protocol.ValidID(nodeID) {
		return fail(400, "invalid_request", "invalid node_id")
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
	err := m.s.tx(func(tx *storeTx) error {
		var err error
		stored, inserted, err = appendMeteringEntry(tx, candidate)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) {
				return fail(409, "overflow", "adjustment overflows accumulated balance")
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
	if !protocol.ValidID(req.SandboxID) {
		return fail(400, "invalid_request", "valid sandbox_id required")
	}
	if req.BytesUp < 0 || req.BytesDown < 0 {
		return fail(400, "invalid_request", "relay byte counts must be non-negative")
	}
	totalBytes, err := checkedAddInt64(req.BytesUp, req.BytesDown)
	if err != nil || totalBytes > maxRelayBytesPerWindow {
		return fail(400, "invalid_request", "relay byte count exceeds per-window limit")
	}
	now := m.s.now().UTC()
	winStart, winEnd := req.WindowStart.UTC(), req.WindowEnd.UTC()
	if req.WindowStart.IsZero() && req.WindowEnd.IsZero() {
		winStart, winEnd = now, now
	} else if req.WindowStart.IsZero() || req.WindowEnd.IsZero() {
		return fail(400, "invalid_request", "window_start and window_end must be provided together")
	}
	if winEnd.Before(winStart) {
		return fail(400, "invalid_request", "window_end must not precede window_start")
	}
	if winEnd.Sub(winStart) > maxRelayWindowDuration {
		return fail(400, "invalid_request", "relay report window exceeds maximum duration")
	}

	b, err := get[protocol.Sandbox](m.s.store.db, "sandbox", req.SandboxID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "sandbox not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	if totalBytes == 0 {
		write(w, http.StatusOK, map[string]any{"accepted": true, "duplicate": false, "delta": int64(0)})
		return nil
	}

	idemKey := "relay:" + req.ReportID + ":total"
	candidate := protocol.MeteringLedgerEntry{
		IdempotencyKey: idemKey,
		OrgID:          b.OrgID,
		ProjectID:      m.s.projectOf(b.Project),
		Subject:        b.Owner,
		SandboxID:      b.ID,
		NodeID:         b.NodeID,
		MetricKind:     protocol.MetricRelayBytes,
		Delta:          totalBytes,
		WindowStart:    winStart,
		WindowEnd:      winEnd,
		Source:         "relay_report",
		RecordedAt:     now,
	}

	var stored protocol.MeteringLedgerEntry
	var inserted bool
	err = m.s.tx(func(tx *storeTx) error {
		var err error
		stored, inserted, err = appendMeteringEntry(tx, candidate)
		if err != nil {
			if errors.Is(err, errMeteringOverflow) {
				return fail(409, "overflow", "relay report overflows accumulated balance")
			}
			return err
		}
		if !inserted {
			if stored.SandboxID != candidate.SandboxID || stored.Delta != candidate.Delta {
				return fail(409, "idempotency_conflict", "report_id was used for a different relay usage report")
			}
		}
		return nil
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
