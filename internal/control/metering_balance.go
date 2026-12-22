package control

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	secondsPerHour         int64  = 3600
	mibSecondsPerGBHour    int64  = 1024 * 3600
	fixedPointScale        uint64 = 10000
	maxRelayBytesPerWindow int64  = 100 << 30
	maxRelayWindowDuration        = 24 * time.Hour

	maxAdjustmentVCPUSeconds      int64 = 100_000_000_000
	maxAdjustmentMemoryMiBSeconds int64 = 1_000_000_000_000_000
	maxAdjustmentGPUSeconds       int64 = 100_000_000_000
	maxAdjustmentRelayBytes       int64 = 1000 << 40
	// Reserve 75% of int64 range so repeated adjustments can never block normal runtime settlement or revocation.
	maxAdjustmentAccumulatedAbs int64 = math.MaxInt64 / 4
)

// Fixed SQL statements shared across SQLite, PostgreSQL, and MySQL (via mysqlStatement).
const (
	sqlSelectWindowByKey = `SELECT window_id,sandbox_id,boot_id,org_id,project_id,subject,node_id,close_reason,generation,vcpu,memory_mib,opened_at,last_tick_at,closed_at FROM metering_windows WHERE sandbox_id=$1 AND generation=$2 AND boot_id=$3`

	sqlSelectOpenWindowsBySandbox = `SELECT window_id,sandbox_id,boot_id,org_id,project_id,subject,node_id,close_reason,generation,vcpu,memory_mib,opened_at,last_tick_at,closed_at FROM metering_windows WHERE sandbox_id=$1 AND closed_at=0 ORDER BY opened_at ASC, window_id ASC`

	sqlInsertMeteringWindow = `INSERT INTO metering_windows(window_id,sandbox_id,boot_id,org_id,project_id,subject,node_id,close_reason,generation,vcpu,memory_mib,opened_at,last_tick_at,closed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(sandbox_id,generation,boot_id) DO NOTHING`

	sqlUpdateWindowTick = `UPDATE metering_windows SET last_tick_at=$1 WHERE window_id=$2 AND closed_at=0`

	sqlCloseWindow = `UPDATE metering_windows SET last_tick_at=$1,closed_at=$2,close_reason=$3 WHERE window_id=$4 AND closed_at=0`

	sqlSelectLedgerByIdemKey = `SELECT entry_id,idem_key,org_id,project_id,subject,sandbox_id,node_id,metric_kind,source,delta,window_start,window_end,recorded_at FROM metering_ledger WHERE idem_key=$1`

	sqlInsertMeteringLedger = `INSERT INTO metering_ledger(entry_id,idem_key,org_id,project_id,subject,sandbox_id,node_id,metric_kind,source,delta,window_start,window_end,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT(idem_key) DO NOTHING`

	sqlSelectBalance = `SELECT balance_units FROM metering_balances WHERE scope_kind=$1 AND scope_id=$2 AND metric_kind=$3`

	sqlUpsertMeteringBalance = `INSERT INTO metering_balances(scope_kind,scope_id,metric_kind,balance_units) VALUES($1,$2,$3,$4) ON CONFLICT(scope_kind,scope_id,metric_kind) DO UPDATE SET balance_units=metering_balances.balance_units+excluded.balance_units`

	sqlSelectScopeBalances = `SELECT metric_kind,balance_units FROM metering_balances WHERE scope_kind=$1 AND scope_id=$2`

	sqlSelectSandboxLedgerSubjects = `SELECT DISTINCT subject FROM metering_ledger WHERE project_id=$1 AND sandbox_id=$2`

	sqlSelectSandboxRelayWindowDeltas = `SELECT delta FROM metering_ledger WHERE sandbox_id=$1 AND metric_kind=$2 AND source=$3 AND window_end>$4 AND window_start<$5`

	sqlSelectSandboxRelayRecordedDeltas = `SELECT delta FROM metering_ledger WHERE sandbox_id=$1 AND metric_kind=$2 AND source=$3 AND recorded_at>$4`
)

var (
	errMeteringOverflow        = errors.New("metering integer overflow")
	errMeteringAdjustmentBound = errors.New("metering adjustment exceeds safe balance headroom")
)

type metricTotals struct {
	vcpuSeconds       int64
	memoryMiBSeconds  int64
	relayBytes        int64
	gpuSeconds        int64
	storageMiBSeconds int64
}

func (t *metricTotals) add(kind protocol.MetricKind, delta int64) error {
	var err error
	switch kind {
	case protocol.MetricVCPUSeconds:
		t.vcpuSeconds, err = checkedAddInt64(t.vcpuSeconds, delta)
	case protocol.MetricMemoryMiBSeconds:
		t.memoryMiBSeconds, err = checkedAddInt64(t.memoryMiBSeconds, delta)
	case protocol.MetricRelayBytes:
		t.relayBytes, err = checkedAddInt64(t.relayBytes, delta)
	case protocol.MetricStorageMiBSeconds:
		t.storageMiBSeconds, err = checkedAddInt64(t.storageMiBSeconds, delta)
	case protocol.MetricGPUSeconds:
		t.gpuSeconds, err = checkedAddInt64(t.gpuSeconds, delta)
	default:
		return fmt.Errorf("unsupported metric kind %q", kind)
	}
	return err
}

func validMetricKind(kind protocol.MetricKind) bool {
	switch kind {
	case protocol.MetricVCPUSeconds, protocol.MetricMemoryMiBSeconds, protocol.MetricRelayBytes, protocol.MetricGPUSeconds, protocol.MetricStorageMiBSeconds:
		return true
	default:
		return false
	}
}

func maxAdjustmentAbsDelta(kind protocol.MetricKind) int64 {
	switch kind {
	case protocol.MetricVCPUSeconds:
		return maxAdjustmentVCPUSeconds
	case protocol.MetricMemoryMiBSeconds, protocol.MetricStorageMiBSeconds:
		return maxAdjustmentMemoryMiBSeconds
	case protocol.MetricRelayBytes:
		return maxAdjustmentRelayBytes
	case protocol.MetricGPUSeconds:
		return maxAdjustmentGPUSeconds
	default:
		return 0
	}
}

func encodedScopeKey(prefix, first, second string) string {
	if first == "" || second == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte(first))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(second))
	return prefix + ":" + hex.EncodeToString(h.Sum(nil))
}

// userBalanceScopeID encodes (project_id, subject) into a constant 67-byte unambiguous key
// so balances remain strictly project-isolated and never exceed MySQL VARBINARY(1024).
func userBalanceScopeID(projectID, subject string) string {
	return encodedScopeKey("pu", projectID, subject)
}

// orgProjectBalanceScopeID isolates organization balance rows per project so one project
// can never overflow or interfere with another project's settlement in the same organization.
func orgProjectBalanceScopeID(orgID, projectID string) string {
	return encodedScopeKey("op", orgID, projectID)
}

func validMeteringScope(scope string) bool {
	switch scope {
	case "org", "project", "user", "sandbox":
		return true
	default:
		return false
	}
}

func checkedAddInt64(a, b int64) (int64, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, errMeteringOverflow
	}
	return a + b, nil
}

func checkedMulInt64(a, b int64) (int64, error) {
	if a == 0 || b == 0 {
		return 0, nil
	}
	if (a == -1 && b == math.MinInt64) || (b == -1 && a == math.MinInt64) {
		return 0, errMeteringOverflow
	}
	res := a * b
	if res/b != a {
		return 0, errMeteringOverflow
	}
	return res, nil
}

func absUint64(v int64) (uint64, bool) {
	if v < 0 {
		return uint64(-(v + 1)) + 1, true
	}
	return uint64(v), false
}

// formatScaledInt64 formats value/divisor as a 4-decimal fixed-point string using
// pure integer arithmetic (zero floating-point operations, overflow-safe for all int64).
func formatScaledInt64(value, divisor int64) string {
	if divisor <= 0 {
		return "0.0000"
	}
	mag, neg := absUint64(value)
	div := uint64(divisor)
	whole := mag / div
	rem := mag % div
	hi, lo := bits.Mul64(rem, fixedPointScale)
	frac, _ := bits.Div64(hi, lo, div)
	if whole == 0 && frac == 0 {
		return "0.0000"
	}
	if neg {
		return fmt.Sprintf("-%d.%04d", whole, frac)
	}
	return fmt.Sprintf("%d.%04d", whole, frac)
}

func buildMeteringSummary(scope, scopeID string, from, to time.Time, totals metricTotals) protocol.MeteringSummary {
	return protocol.MeteringSummary{
		Scope:                scope,
		ScopeID:              scopeID,
		From:                 from,
		To:                   to,
		CPUSeconds:           totals.vcpuSeconds,
		MemoryMiBSeconds:     totals.memoryMiBSeconds,
		RelayBytes:           totals.relayBytes,
		GPUSeconds:           totals.gpuSeconds,
		StorageMiBSeconds:    totals.storageMiBSeconds,
		CPUHoursDisplay:      formatScaledInt64(totals.vcpuSeconds, secondsPerHour),
		MemoryGBHoursDisplay: formatScaledInt64(totals.memoryMiBSeconds, mibSecondsPerGBHour),
		GPUHoursDisplay:      formatScaledInt64(totals.gpuSeconds, secondsPerHour),
		NegativeBalance:      totals.vcpuSeconds < 0 || totals.memoryMiBSeconds < 0 || totals.relayBytes < 0 || totals.gpuSeconds < 0 || totals.storageMiBSeconds < 0,
	}
}

func scanLedgerEntry(scan func(...any) error) (protocol.MeteringLedgerEntry, error) {
	var e protocol.MeteringLedgerEntry
	var kind string
	var winStartMS, winEndMS, recMS int64
	if err := scan(
		&e.EntryID, &e.IdempotencyKey, &e.OrgID, &e.ProjectID, &e.Subject,
		&e.SandboxID, &e.NodeID, &kind, &e.Source,
		&e.Delta, &winStartMS, &winEndMS, &recMS,
	); err != nil {
		return protocol.MeteringLedgerEntry{}, err
	}
	e.MetricKind = protocol.MetricKind(kind)
	e.WindowStart = time.UnixMilli(winStartMS).UTC()
	e.WindowEnd = time.UnixMilli(winEndMS).UTC()
	e.RecordedAt = time.UnixMilli(recMS).UTC()
	return e, nil
}

func getLedgerEntryByIdemKey(q querier, idemKey string) (protocol.MeteringLedgerEntry, bool, error) {
	row := q.QueryRow(sqlSelectLedgerByIdemKey, idemKey)
	entry, err := scanLedgerEntry(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.MeteringLedgerEntry{}, false, nil
	}
	if err != nil {
		return protocol.MeteringLedgerEntry{}, false, err
	}
	return entry, true, nil
}

// appendMeteringEntry appends one immutable ledger record keyed by IdempotencyKey
// and updates all materialized scope balances within the same transaction.
// Replaying the same IdempotencyKey is a strict no-op returning inserted=false.
func appendMeteringEntry(tx *storeTx, entry protocol.MeteringLedgerEntry) (protocol.MeteringLedgerEntry, bool, error) {
	if entry.IdempotencyKey == "" || !validMetricKind(entry.MetricKind) {
		return protocol.MeteringLedgerEntry{}, false, errors.New("invalid metering ledger entry")
	}
	existing, found, err := getLedgerEntryByIdemKey(tx, entry.IdempotencyKey)
	if err != nil {
		return protocol.MeteringLedgerEntry{}, false, err
	}
	if found {
		return existing, false, nil
	}
	if entry.EntryID == "" {
		entry.EntryID = protocol.NewID("mentry")
	}
	entry.WindowStart = entry.WindowStart.UTC()
	entry.WindowEnd = entry.WindowEnd.UTC()
	entry.RecordedAt = entry.RecordedAt.UTC()
	res, err := tx.Exec(
		sqlInsertMeteringLedger,
		entry.EntryID,
		entry.IdempotencyKey,
		entry.OrgID,
		entry.ProjectID,
		entry.Subject,
		entry.SandboxID,
		entry.NodeID,
		string(entry.MetricKind),
		entry.Source,
		entry.Delta,
		entry.WindowStart.UnixMilli(),
		entry.WindowEnd.UnixMilli(),
		entry.RecordedAt.UnixMilli(),
	)
	if err != nil {
		return protocol.MeteringLedgerEntry{}, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return protocol.MeteringLedgerEntry{}, false, err
	}
	switch affected {
	case 0:
		existing, found, err := getLedgerEntryByIdemKey(tx, entry.IdempotencyKey)
		if err != nil {
			return protocol.MeteringLedgerEntry{}, false, err
		}
		if found {
			return existing, false, nil
		}
		return protocol.MeteringLedgerEntry{}, false, errors.New("metering ledger conflict without existing row")
	case 1:
	default:
		return protocol.MeteringLedgerEntry{}, false, fmt.Errorf("unexpected metering ledger rows affected: %d", affected)
	}
	scopes := []struct{ kind, id string }{
		{"org", orgProjectBalanceScopeID(entry.OrgID, entry.ProjectID)},
		{"project", entry.ProjectID},
		{"user", userBalanceScopeID(entry.ProjectID, entry.Subject)},
		{"sandbox", entry.SandboxID},
	}
	var maxAbs uint64
	if entry.Source == "adjustment" {
		maxAbs = uint64(maxAdjustmentAccumulatedAbs)
	}
	for _, sc := range scopes {
		if sc.id == "" {
			continue
		}
		if err := applyBalanceDelta(tx, sc.kind, sc.id, entry.MetricKind, entry.Delta, maxAbs); err != nil {
			return protocol.MeteringLedgerEntry{}, false, err
		}
	}
	return entry, true, nil
}

func applyBalanceDelta(tx *storeTx, scopeKind, scopeID string, kind protocol.MetricKind, delta int64, maxAbs uint64) error {
	var current int64
	err := tx.QueryRow(sqlSelectBalance, scopeKind, scopeID, string(kind)).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	next := delta
	if err == nil {
		next, err = checkedAddInt64(current, delta)
		if err != nil {
			return err
		}
	}
	if maxAbs > 0 {
		if mag, _ := absUint64(next); mag > maxAbs {
			return errMeteringAdjustmentBound
		}
	}
	_, err = tx.Exec(sqlUpsertMeteringBalance, scopeKind, scopeID, string(kind), delta)
	return err
}

func readScopeBalances(q querier, scopeKind, scopeID string) (metricTotals, error) {
	rows, err := q.Query(sqlSelectScopeBalances, scopeKind, scopeID)
	if err != nil {
		return metricTotals{}, err
	}
	defer rows.Close()
	var totals metricTotals
	for rows.Next() {
		var kind string
		var units int64
		if err := rows.Scan(&kind, &units); err != nil {
			return metricTotals{}, err
		}
		if !validMetricKind(protocol.MetricKind(kind)) {
			continue
		}
		if err := totals.add(protocol.MetricKind(kind), units); err != nil {
			return metricTotals{}, err
		}
	}
	return totals, rows.Err()
}
