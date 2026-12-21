package control

import (
	"reflect"
	"strings"
	"testing"
)

func TestMeteringMySQLDialectTranslation(t *testing.T) {
	cases := []struct {
		name      string
		query     string
		args      []any
		wantSub   []string
		forbidSub []string
		wantArgs  []any
	}{
		{
			name:      "select_window_by_key",
			query:     sqlSelectWindowByKey,
			args:      []any{"sbx-1", int64(1), "boot-1"},
			wantSub:   []string{"WHERE sandbox_id=? AND generation=? AND boot_id=?"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"sbx-1", int64(1), "boot-1"},
		},
		{
			name:      "select_open_windows_by_sandbox",
			query:     sqlSelectOpenWindowsBySandbox,
			args:      []any{"sbx-1"},
			wantSub:   []string{"WHERE sandbox_id=? AND closed_at=0 ORDER BY opened_at ASC, window_id ASC"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"sbx-1"},
		},
		{
			name:      "insert_window",
			query:     sqlInsertMeteringWindow,
			args:      []any{"w1", "sbx-1", "boot-1", "org-1", "poc", "bob", "node-1", "", int64(1), int64(2), int64(2048), int64(1000), int64(1000), int64(0)},
			wantSub:   []string{"INSERT INTO metering_windows(", "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", "ON DUPLICATE KEY UPDATE sandbox_id=sandbox_id"},
			forbidSub: []string{"$1", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"w1", "sbx-1", "boot-1", "org-1", "poc", "bob", "node-1", "", int64(1), int64(2), int64(2048), int64(1000), int64(1000), int64(0)},
		},
		{
			name:      "update_window_tick",
			query:     sqlUpdateWindowTick,
			args:      []any{int64(2000), "w1"},
			wantSub:   []string{"UPDATE metering_windows SET last_tick_at=? WHERE window_id=? AND closed_at=0"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{int64(2000), "w1"},
		},
		{
			name:      "close_window",
			query:     sqlCloseWindow,
			args:      []any{int64(2000), int64(2500), "stopped", "w1"},
			wantSub:   []string{"UPDATE metering_windows SET last_tick_at=?,closed_at=?,close_reason=? WHERE window_id=? AND closed_at=0"},
			forbidSub: []string{"$1", "$2", "$3", "$4"},
			wantArgs:  []any{int64(2000), int64(2500), "stopped", "w1"},
		},
		{
			name:      "select_ledger_by_idem_key",
			query:     sqlSelectLedgerByIdemKey,
			args:      []any{"win:w1:vcpu_seconds:2000"},
			wantSub:   []string{"FROM metering_ledger WHERE idem_key=?"},
			forbidSub: []string{"$1"},
			wantArgs:  []any{"win:w1:vcpu_seconds:2000"},
		},
		{
			name:      "insert_ledger",
			query:     sqlInsertMeteringLedger,
			args:      []any{"e1", "k1", "o1", "p1", "u1", "s1", "n1", "vcpu_seconds", "window_tick", int64(10), int64(1000), int64(2000), int64(2000)},
			wantSub:   []string{"INSERT INTO metering_ledger(", "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", "ON DUPLICATE KEY UPDATE idem_key=idem_key"},
			forbidSub: []string{"$1", "ON CONFLICT", "DO NOTHING"},
			wantArgs:  []any{"e1", "k1", "o1", "p1", "u1", "s1", "n1", "vcpu_seconds", "window_tick", int64(10), int64(1000), int64(2000), int64(2000)},
		},
		{
			name:      "select_balance",
			query:     sqlSelectBalance,
			args:      []any{"project", "poc", "vcpu_seconds"},
			wantSub:   []string{"FROM metering_balances WHERE scope_kind=? AND scope_id=? AND metric_kind=?"},
			forbidSub: []string{"$1", "$2", "$3"},
			wantArgs:  []any{"project", "poc", "vcpu_seconds"},
		},
		{
			name:      "upsert_balance",
			query:     sqlUpsertMeteringBalance,
			args:      []any{"project", "poc", "vcpu_seconds", int64(-100)},
			wantSub:   []string{"INSERT INTO metering_balances(scope_kind,scope_id,metric_kind,balance_units) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE balance_units=metering_balances.balance_units+VALUES(balance_units)"},
			forbidSub: []string{"$1", "ON CONFLICT", "excluded.", "=balance_units+"},
			wantArgs:  []any{"project", "poc", "vcpu_seconds", int64(-100)},
		},
		{
			name:      "select_scope_balances",
			query:     sqlSelectScopeBalances,
			args:      []any{"sandbox", "sbx-1"},
			wantSub:   []string{"SELECT metric_kind,balance_units FROM metering_balances WHERE scope_kind=? AND scope_id=?"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"sandbox", "sbx-1"},
		},
		{
			name:      "select_sandbox_ledger_subjects",
			query:     sqlSelectSandboxLedgerSubjects,
			args:      []any{"poc", "sbx-1"},
			wantSub:   []string{"SELECT DISTINCT subject FROM metering_ledger WHERE project_id=? AND sandbox_id=?"},
			forbidSub: []string{"$1", "$2"},
			wantArgs:  []any{"poc", "sbx-1"},
		},
		{
			name:      "select_sandbox_relay_window_deltas",
			query:     sqlSelectSandboxRelayWindowDeltas,
			args:      []any{"sbx-1", "relay_bytes", "relay_report", int64(1000), int64(5000)},
			wantSub:   []string{"SELECT delta FROM metering_ledger WHERE sandbox_id=? AND metric_kind=? AND source=? AND window_end>? AND window_start<?"},
			forbidSub: []string{"$1", "$2", "$3", "$4", "$5"},
			wantArgs:  []any{"sbx-1", "relay_bytes", "relay_report", int64(1000), int64(5000)},
		},
		{
			name:      "select_sandbox_relay_recorded_deltas",
			query:     sqlSelectSandboxRelayRecordedDeltas,
			args:      []any{"sbx-1", "relay_bytes", "relay_report", int64(1000)},
			wantSub:   []string{"SELECT delta FROM metering_ledger WHERE sandbox_id=? AND metric_kind=? AND source=? AND recorded_at>?"},
			forbidSub: []string{"$1", "$2", "$3", "$4"},
			wantArgs:  []any{"sbx-1", "relay_bytes", "relay_report", int64(1000)},
		},
		{
			name:      "dynamic_aggregate_query",
			query:     "SELECT metric_kind,delta FROM metering_ledger WHERE project_id=$1 AND subject=$2 AND recorded_at>=$3 AND recorded_at<=$4",
			args:      []any{"poc", "bob", int64(1000), int64(5000)},
			wantSub:   []string{"WHERE project_id=? AND subject=? AND recorded_at>=? AND recorded_at<=?"},
			forbidSub: []string{"$1", "$2", "$3", "$4"},
			wantArgs:  []any{"poc", "bob", int64(1000), int64(5000)},
		},
		{
			name:      "dynamic_ledger_page_query",
			query:     "SELECT entry_id,idem_key,org_id,project_id,subject,sandbox_id,node_id,metric_kind,source,delta,window_start,window_end,recorded_at FROM metering_ledger WHERE project_id=$1 AND metric_kind=$2 ORDER BY recorded_at DESC, entry_id DESC LIMIT $3 OFFSET $4",
			args:      []any{"poc", "relay_bytes", 50, 10},
			wantSub:   []string{"WHERE project_id=? AND metric_kind=? ORDER BY recorded_at DESC, entry_id DESC LIMIT ? OFFSET ?"},
			forbidSub: []string{"$1", "$2", "$3", "$4"},
			wantArgs:  []any{"poc", "relay_bytes", 50, 10},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, gotArgs := mysqlStatement(tc.query, tc.args)
			if got == tc.query && strings.Contains(tc.query, "$1") {
				t.Fatalf("query was left untranslated: %s", got)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(got, sub) {
					t.Fatalf("translated query %q missing %q", got, sub)
				}
			}
			for _, sub := range tc.forbidSub {
				if strings.Contains(got, sub) {
					t.Fatalf("translated query %q still contains %q", got, sub)
				}
			}
			if !reflect.DeepEqual(gotArgs, tc.wantArgs) {
				t.Fatalf("args=%#v want %#v", gotArgs, tc.wantArgs)
			}
		})
	}

	// Verify PostgreSQL ON CONFLICT DO UPDATE explicitly table-qualifies balance_units to avoid SQLSTATE 42702.
	if !strings.Contains(sqlUpsertMeteringBalance, "SET balance_units=metering_balances.balance_units+excluded.balance_units") {
		t.Fatalf("PG upsert lacks qualified target column: %s", sqlUpsertMeteringBalance)
	}
}
