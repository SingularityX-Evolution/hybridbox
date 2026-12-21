package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMeteringFormatScaledInt64(t *testing.T) {
	cases := []struct {
		name    string
		value   int64
		divisor int64
		want    string
	}{
		{"zero", 0, 3600, "0.0000"},
		{"invalid_divisor", 100, 0, "0.0000"},
		{"exact_hour", 3600, 3600, "1.0000"},
		{"twelve_and_half", 45000, 3600, "12.5000"},
		{"negative_twelve_and_half", -45000, 3600, "-12.5000"},
		{"negative_quarter", -900, 3600, "-0.2500"},
		{"negative_tiny_truncates_to_unsigned_zero", -1, 3686400, "0.0000"},
		{"one_gib_hour", 1024 * 3600, mibSecondsPerGBHour, "1.0000"},
		{"half_gib_hour", 512 * 3600, mibSecondsPerGBHour, "0.5000"},
		{"negative_gib_hour", -2048 * 3600, mibSecondsPerGBHour, "-2.0000"},
		{"multi_day_large", 365 * 86400 * 64, 3600, "560640.0000"},
		{"max_int64", math.MaxInt64, 3600, "2562047788015215.5019"},
		{"min_int64", math.MinInt64, 3600, "-2562047788015215.5022"},
		{"max_int64_gib", math.MaxInt64, mibSecondsPerGBHour, "2501999792983.6088"},
		{"min_int64_gib", math.MinInt64, mibSecondsPerGBHour, "-2501999792983.6088"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatScaledInt64(tc.value, tc.divisor); got != tc.want {
				t.Fatalf("formatScaledInt64(%d, %d) = %q, want %q", tc.value, tc.divisor, got, tc.want)
			}
		})
	}
}

func TestMeteringCheckedInt64Arithmetic(t *testing.T) {
	if _, err := checkedAddInt64(math.MaxInt64, 1); !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected add overflow, got %v", err)
	}
	if _, err := checkedAddInt64(math.MinInt64, -1); !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected negative add overflow, got %v", err)
	}
	if got, err := checkedAddInt64(math.MaxInt64, -math.MaxInt64); err != nil || got != 0 {
		t.Fatalf("got %d, %v", got, err)
	}
	if _, err := checkedMulInt64(math.MaxInt64, 2); !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected mul overflow, got %v", err)
	}
	if _, err := checkedMulInt64(math.MinInt64, -1); !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected MinInt64*-1 overflow, got %v", err)
	}
	if _, err := checkedMulInt64(-1, math.MinInt64); !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected -1*MinInt64 overflow, got %v", err)
	}
	if got, err := checkedMulInt64(math.MinInt64, 1); err != nil || got != math.MinInt64 {
		t.Fatalf("got %d, %v", got, err)
	}
	if got, err := checkedMulInt64(0, math.MinInt64); err != nil || got != 0 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestMeteringBalancesScopesNegativeAndOverflow(t *testing.T) {
	f := newFixture(t, "operator")
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	entry := protocol.MeteringLedgerEntry{
		IdempotencyKey: "test:scope-entry-1",
		OrgID:          "org-alpha",
		ProjectID:      "poc",
		Subject:        "bob",
		SandboxID:      "sbx-1",
		NodeID:         "node-1",
		MetricKind:     protocol.MetricVCPUSeconds,
		Delta:          1800,
		WindowStart:    now,
		WindowEnd:      now.Add(15 * time.Minute),
		Source:         "window_tick",
		RecordedAt:     now.Add(15 * time.Minute),
	}

	// Replay 10 times; strictly recorded once across all 4 scopes.
	for i := 0; i < 10; i++ {
		err := f.s.tx(func(tx *storeTx) error {
			_, inserted, err := appendMeteringEntry(tx, entry)
			if err != nil {
				return err
			}
			if (i == 0) != inserted {
				t.Fatalf("iteration %d: inserted=%v want %v", i, inserted, i == 0)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, sc := range []struct{ kind, id string }{
		{"org", orgProjectBalanceScopeID("org-alpha", "poc")},
		{"project", "poc"},
		{"user", userBalanceScopeID("poc", "bob")},
		{"sandbox", "sbx-1"},
	} {
		totals, err := readScopeBalances(f.s.store.db, sc.kind, sc.id)
		if err != nil {
			t.Fatal(sc, err)
		}
		if totals.vcpuSeconds != 1800 {
			t.Fatalf("%s/%s: got %d want 1800", sc.kind, sc.id, totals.vcpuSeconds)
		}
	}
	// Bare subject and bare org_id must NOT receive cross-project shared balance rows.
	for _, bare := range []struct{ kind, id string }{{"user", "bob"}, {"org", "org-alpha"}} {
		bareTotals, err := readScopeBalances(f.s.store.db, bare.kind, bare.id)
		if err != nil || bareTotals.vcpuSeconds != 0 {
			t.Fatalf("bare %s/%s scope polluted: %+v err=%v", bare.kind, bare.id, bareTotals, err)
		}
	}
	// Verify fixed-length unambiguous encoding properties (constant 67 bytes, null-delimited).
	longUserKey := userBalanceScopeID("poc", strings.Repeat("u", 2000))
	if len(longUserKey) != 67 || !strings.HasPrefix(longUserKey, "pu:") {
		t.Fatalf("unexpected encoded user key length/prefix: %d %q", len(longUserKey), longUserKey)
	}
	if userBalanceScopeID("a/b", "c") == userBalanceScopeID("a", "b/c") {
		t.Fatal("user scope key encoding is ambiguous across slash boundaries")
	}
	if orgProjectBalanceScopeID("org-alpha", "poc") == orgProjectBalanceScopeID("org-alpha", "secondary") {
		t.Fatal("org scope key encoding collided across projects")
	}

	// Apply a negative reversal larger than prior balance to verify negative balance support.
	rev := entry
	rev.EntryID = ""
	rev.IdempotencyKey = "test:scope-reversal-1"
	rev.Delta = -5400
	rev.Source = "adjustment"
	if err := f.s.tx(func(tx *storeTx) error {
		_, inserted, err := appendMeteringEntry(tx, rev)
		if err != nil || !inserted {
			t.Fatalf("reversal failed: inserted=%v err=%v", inserted, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	totals, err := readScopeBalances(f.s.store.db, "project", "poc")
	if err != nil {
		t.Fatal(err)
	}
	summary := buildMeteringSummary("project", "poc", time.Time{}, time.Time{}, totals)
	if summary.CPUSeconds != -3600 || summary.CPUHoursDisplay != "-1.0000" || !summary.NegativeBalance {
		t.Fatalf("unexpected negative summary: %+v", summary)
	}

	// Verify adjustment headroom cap rolls back cleanly.
	overHeadroom := rev
	overHeadroom.EntryID = ""
	overHeadroom.IdempotencyKey = "test:scope-headroom-1"
	overHeadroom.Delta = -maxAdjustmentAccumulatedAbs
	overHeadroom.Source = "adjustment"
	err = f.s.tx(func(tx *storeTx) error {
		_, _, err := appendMeteringEntry(tx, overHeadroom)
		return err
	})
	if !errors.Is(err, errMeteringAdjustmentBound) {
		t.Fatalf("expected adjustment headroom error, got %v", err)
	}

	// Verify int64 overflow rolls back both ledger and balance writes atomically.
	huge := rev
	huge.EntryID = ""
	huge.IdempotencyKey = "test:scope-overflow-1"
	huge.Delta = math.MinInt64
	huge.Source = "window_tick"
	err = f.s.tx(func(tx *storeTx) error {
		_, _, err := appendMeteringEntry(tx, huge)
		return err
	})
	if !errors.Is(err, errMeteringOverflow) {
		t.Fatalf("expected overflow error, got %v", err)
	}
	if _, found, err := getLedgerEntryByIdemKey(f.s.store.db, huge.IdempotencyKey); err != nil || found {
		t.Fatalf("overflow ledger entry was not rolled back: found=%v err=%v", found, err)
	}
	afterTotals, err := readScopeBalances(f.s.store.db, "project", "poc")
	if err != nil || afterTotals.vcpuSeconds != -3600 {
		t.Fatalf("balance changed after rollback: %+v err=%v", afterTotals, err)
	}
}

type meteringRowsProbe struct {
	insertAffected int64
	balanceUpserts int
	selectCount    int
}

type meteringProbeConnector struct{ state *meteringRowsProbe }

func (c meteringProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return &meteringProbeConn{state: c.state}, nil
}
func (c meteringProbeConnector) Driver() driver.Driver { return meteringProbeDriver{c.state} }

type meteringProbeDriver struct{ state *meteringRowsProbe }

func (d meteringProbeDriver) Open(string) (driver.Conn, error) {
	return &meteringProbeConn{state: d.state}, nil
}

type meteringProbeConn struct{ state *meteringRowsProbe }

func (*meteringProbeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (*meteringProbeConn) Close() error                        { return nil }
func (*meteringProbeConn) Begin() (driver.Tx, error)           { return meteringProbeTx{}, nil }

func (c *meteringProbeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(q, "INTO metering_ledger") {
		return driver.RowsAffected(c.state.insertAffected), nil
	}
	if strings.Contains(q, "INTO metering_balances") {
		c.state.balanceUpserts++
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(1), nil
}

func (c *meteringProbeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "FROM metering_ledger WHERE idem_key") {
		c.state.selectCount++
		// First check returns no rows; second check (after RowsAffected==0) returns the existing row.
		if c.state.selectCount == 1 {
			return &meteringProbeRows{cols: 13, done: true}, nil
		}
		return &meteringProbeRows{
			cols: 13,
			vals: []driver.Value{
				"mentry-existing", "idem-0", "org-1", "poc", "bob", "sbx-1", "node-1",
				"vcpu_seconds", "window_tick", int64(60), int64(1000), int64(2000), int64(2000),
			},
		}, nil
	}
	if strings.Contains(q, "FROM metering_balances") {
		return &meteringProbeRows{cols: 1, done: true}, nil
	}
	return &meteringProbeRows{cols: 1, done: true}, nil
}

type meteringProbeTx struct{}

func (meteringProbeTx) Commit() error   { return nil }
func (meteringProbeTx) Rollback() error { return nil }

type meteringProbeRows struct {
	cols int
	vals []driver.Value
	done bool
}

func (r *meteringProbeRows) Columns() []string { return make([]string, r.cols) }
func (*meteringProbeRows) Close() error        { return nil }
func (r *meteringProbeRows) Next(dst []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dst, r.vals)
	return nil
}

func TestMeteringAppendRowsAffectedBranches(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		affected     int64
		wantInserted bool
		wantErr      bool
		wantUpserts  int
	}{
		{"conflict_zero_no_balance_update", 0, false, false, 0},
		{"insert_one_updates_all_four_scopes", 1, true, false, 4},
		{"unexpected_two_errors_without_balance_update", 2, false, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := &meteringRowsProbe{insertAffected: tc.affected}
			pool := sql.OpenDB(meteringProbeConnector{probe})
			defer pool.Close()
			db := &storeDB{pool: pool}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			entry := protocol.MeteringLedgerEntry{
				IdempotencyKey: "idem-0",
				OrgID:          "org-1",
				ProjectID:      "poc",
				Subject:        "bob",
				SandboxID:      "sbx-1",
				NodeID:         "node-1",
				MetricKind:     protocol.MetricVCPUSeconds,
				Delta:          60,
				WindowStart:    now,
				WindowEnd:      now.Add(time.Minute),
				Source:         "window_tick",
				RecordedAt:     now.Add(time.Minute),
			}
			_, inserted, err := appendMeteringEntry(tx, entry)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if inserted != tc.wantInserted {
				t.Fatalf("inserted=%v want %v", inserted, tc.wantInserted)
			}
			if probe.balanceUpserts != tc.wantUpserts {
				t.Fatalf("balanceUpserts=%d want %d", probe.balanceUpserts, tc.wantUpserts)
			}
		})
	}
}
