package control

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func init() {
	newMeteringRecorder = func(s *Server) meteringRecorder {
		return &ledgerMetering{s: s}
	}
}

type ledgerMetering struct {
	s *Server
}

type meteringWindowRow struct {
	windowID    string
	sandboxID   string
	bootID      string
	orgID       string
	projectID   string
	subject     string
	nodeID      string
	closeReason string
	generation  int64
	vcpu        int64
	memoryMiB   int64
	openedAt    int64
	lastTickAt  int64
	closedAt    int64
}

func scanWindowRow(scan func(...any) error) (meteringWindowRow, error) {
	var w meteringWindowRow
	err := scan(
		&w.windowID, &w.sandboxID, &w.bootID, &w.orgID, &w.projectID,
		&w.subject, &w.nodeID, &w.closeReason,
		&w.generation, &w.vcpu, &w.memoryMiB, &w.openedAt, &w.lastTickAt, &w.closedAt,
	)
	return w, err
}

func getWindowByKey(q querier, sandboxID string, generation int64, bootID string) (meteringWindowRow, bool, error) {
	row := q.QueryRow(sqlSelectWindowByKey, sandboxID, generation, bootID)
	w, err := scanWindowRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return meteringWindowRow{}, false, nil
	}
	if err != nil {
		return meteringWindowRow{}, false, err
	}
	return w, true, nil
}

func listOpenWindows(q querier, sandboxID string) ([]meteringWindowRow, error) {
	rows, err := q.Query(sqlSelectOpenWindowsBySandbox, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]meteringWindowRow, 0, 1)
	for rows.Next() {
		w, err := scanWindowRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (m *ledgerMetering) effectiveNow(now time.Time) time.Time {
	if now.IsZero() {
		return m.s.now().UTC()
	}
	return now.UTC()
}

func sandboxGPUCount(b protocol.Sandbox) int64 {
	if b.Resources.GPU != nil && b.Resources.GPU.Count > 0 {
		return int64(b.Resources.GPU.Count)
	}
	return 0
}

// OnSandboxWindowOpen idempotently opens a runtime window keyed by (sandbox_id, generation, boot_id).
func (m *ledgerMetering) OnSandboxWindowOpen(tx *storeTx, b protocol.Sandbox, now time.Time) error {
	if b.ID == "" || b.BootID == "" || b.AccessRevoked {
		return nil
	}
	_, exists, err := getWindowByKey(tx, b.ID, b.Generation, b.BootID)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	nowUTC := m.effectiveNow(now)
	nowMS := nowUTC.UnixMilli()

	// Close any stale open window from an earlier generation or boot for the same sandbox.
	stale, err := listOpenWindows(tx, b.ID)
	if err != nil {
		return err
	}
	for _, w := range stale {
		if err := m.settleAndCloseWindow(tx, w, sandboxGPUCount(b), "superseded", nowUTC); err != nil {
			return err
		}
	}

	vcpu := int64(b.Resources.VCPU)
	if vcpu < 0 {
		vcpu = 0
	}
	memMiB := int64(b.Resources.MemoryMiB)
	if memMiB < 0 {
		memMiB = 0
	}
	res, err := tx.Exec(
		sqlInsertMeteringWindow,
		protocol.NewID("mwin"),
		b.ID,
		b.BootID,
		b.OrgID,
		m.s.projectOf(b.Project),
		b.Owner,
		b.NodeID,
		"",
		b.Generation,
		vcpu,
		memMiB,
		nowMS,
		nowMS,
		int64(0),
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	switch affected {
	case 0:
		_, confirmed, err := getWindowByKey(tx, b.ID, b.Generation, b.BootID)
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New("metering window insert conflict without matching window key")
		}
	case 1:
	default:
		return fmt.Errorf("unexpected metering window rows affected: %d", affected)
	}
	return nil
}

// OnSandboxWindowTick advances whole-second usage on an open window without losing sub-second remainders.
// For upgraded sandboxes already running and ready before schema v2, it lazily opens the missing window in tx.
func (m *ledgerMetering) OnSandboxWindowTick(tx *storeTx, b protocol.Sandbox, now time.Time) error {
	if b.ID == "" || b.BootID == "" {
		return nil
	}
	w, exists, err := getWindowByKey(tx, b.ID, b.Generation, b.BootID)
	if err != nil {
		return err
	}
	if !exists {
		if b.Observed == "running" && b.Readiness == "ready" && !b.AccessRevoked && (b.Desired == "" || b.Desired == "running") {
			return m.OnSandboxWindowOpen(tx, b, now)
		}
		return nil
	}
	if w.closedAt != 0 {
		return nil
	}
	nowUTC := m.effectiveNow(now)
	windowEndMS, settled, err := m.settleWindowInterval(tx, w, sandboxGPUCount(b), "window_tick", nowUTC)
	if err != nil || !settled {
		return err
	}
	res, err := tx.Exec(sqlUpdateWindowTick, windowEndMS, w.windowID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("unexpected metering window tick rows affected: %d", affected)
	}
	return nil
}

// OnSandboxWindowClose idempotently settles remaining whole seconds and closes the window.
func (m *ledgerMetering) OnSandboxWindowClose(tx *storeTx, b protocol.Sandbox, reason string, now time.Time) error {
	if b.ID == "" {
		return nil
	}
	nowUTC := m.effectiveNow(now)
	gpuCount := sandboxGPUCount(b)
	if b.BootID != "" && b.Generation > 0 {
		w, exists, err := getWindowByKey(tx, b.ID, b.Generation, b.BootID)
		if err != nil {
			return err
		}
		if exists {
			if w.closedAt != 0 {
				return nil
			}
			return m.settleAndCloseWindow(tx, w, gpuCount, reason, nowUTC)
		}
	}
	openWindows, err := listOpenWindows(tx, b.ID)
	if err != nil {
		return err
	}
	for _, w := range openWindows {
		if err := m.settleAndCloseWindow(tx, w, gpuCount, reason, nowUTC); err != nil {
			return err
		}
	}
	return nil
}

func (m *ledgerMetering) settleAndCloseWindow(tx *storeTx, w meteringWindowRow, gpuCount int64, reason string, nowUTC time.Time) error {
	if w.closedAt != 0 {
		return nil
	}
	windowEndMS, settled, err := m.settleWindowInterval(tx, w, gpuCount, "window_close", nowUTC)
	if err != nil {
		return err
	}
	finalTickMS := w.lastTickAt
	if settled {
		finalTickMS = windowEndMS
	}
	closedAtMS := nowUTC.UnixMilli()
	if closedAtMS < finalTickMS {
		closedAtMS = finalTickMS
	}
	if closedAtMS < w.openedAt {
		closedAtMS = w.openedAt
	}
	if closedAtMS <= 0 {
		closedAtMS = 1
	}
	res, err := tx.Exec(sqlCloseWindow, finalTickMS, closedAtMS, reason, w.windowID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("unexpected metering window close rows affected: %d", affected)
	}
	return nil
}

func (m *ledgerMetering) settleWindowInterval(tx *storeTx, w meteringWindowRow, gpuCount int64, source string, nowUTC time.Time) (int64, bool, error) {
	nowMS := nowUTC.UnixMilli()
	if nowMS <= w.lastTickAt {
		return w.lastTickAt, false, nil
	}
	elapsedMS := nowMS - w.lastTickAt
	deltaSeconds := elapsedMS / 1000
	if deltaSeconds <= 0 {
		return w.lastTickAt, false, nil
	}
	advanceMS, err := checkedMulInt64(deltaSeconds, 1000)
	if err != nil {
		return 0, false, err
	}
	windowEndMS, err := checkedAddInt64(w.lastTickAt, advanceMS)
	if err != nil {
		return 0, false, err
	}
	vcpuDelta, err := checkedMulInt64(w.vcpu, deltaSeconds)
	if err != nil {
		return 0, false, err
	}
	memDelta, err := checkedMulInt64(w.memoryMiB, deltaSeconds)
	if err != nil {
		return 0, false, err
	}
	gpuDelta, err := checkedMulInt64(gpuCount, deltaSeconds)
	if err != nil {
		return 0, false, err
	}

	windowStart := time.UnixMilli(w.lastTickAt).UTC()
	windowEnd := time.UnixMilli(windowEndMS).UTC()
	metrics := []struct {
		kind  protocol.MetricKind
		delta int64
	}{
		{protocol.MetricVCPUSeconds, vcpuDelta},
		{protocol.MetricMemoryMiBSeconds, memDelta},
		{protocol.MetricGPUSeconds, gpuDelta},
	}
	for _, item := range metrics {
		if item.delta == 0 {
			continue
		}
		entry := protocol.MeteringLedgerEntry{
			IdempotencyKey: fmt.Sprintf("win:%s:%s:%d", w.windowID, item.kind, windowEndMS),
			OrgID:          w.orgID,
			ProjectID:      w.projectID,
			Subject:        w.subject,
			SandboxID:      w.sandboxID,
			NodeID:         w.nodeID,
			MetricKind:     item.kind,
			Delta:          item.delta,
			WindowStart:    windowStart,
			WindowEnd:      windowEnd,
			Source:         source,
			RecordedAt:     nowUTC,
		}
		if _, _, err := appendMeteringEntry(tx, entry); err != nil {
			return 0, false, err
		}
	}
	return windowEndMS, true, nil
}
