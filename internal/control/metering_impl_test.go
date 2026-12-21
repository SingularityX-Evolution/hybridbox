package control

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMeteringWindowLifecycleReplayAndSubsecondPrecision(t *testing.T) {
	f := newFixture(t, "operator")
	base := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	now := base
	f.s.now = func() time.Time { return now }

	b := protocol.Sandbox{
		ID:         "sbx-window-1",
		OrgID:      "org-1",
		Project:    "poc",
		Owner:      "bob",
		NodeID:     "node-1",
		Generation: 1,
		BootID:     "boot-alpha",
		Resources: protocol.Resources{
			VCPU:      4,
			MemoryMiB: 2048,
			DiskGiB:   16,
		},
	}

	// Replay OnSandboxWindowOpen 10 times; strictly 1 window row must exist.
	for i := 0; i < 10; i++ {
		if err := f.s.tx(func(tx *storeTx) error {
			return f.s.metering.OnSandboxWindowOpen(tx, b, base.Add(time.Duration(i)*time.Second))
		}); err != nil {
			t.Fatal(err)
		}
	}
	var windowCount int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM metering_windows").Scan(&windowCount); err != nil || windowCount != 1 {
		t.Fatalf("windowCount=%d err=%v", windowCount, err)
	}

	// Sub-second tick accumulation: 5 ticks spaced by 600ms = 3000ms total.
	// Integer remainder stays in last_tick_at so exact 3 seconds are settled with 0 drift.
	for i := 1; i <= 5; i++ {
		tickTime := base.Add(time.Duration(i*600) * time.Millisecond)
		// Replay each tick 10 times at the same timestamp.
		for r := 0; r < 10; r++ {
			if err := f.s.tx(func(tx *storeTx) error {
				return f.s.metering.OnSandboxWindowTick(tx, b, tickTime)
			}); err != nil {
				t.Fatal(err)
			}
		}
	}

	totals, err := readScopeBalances(f.s.store.db, "sandbox", b.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 3 seconds * 4 vCPU = 12 vcpu_seconds; 3 seconds * 2048 MiB = 6144 memory_mib_seconds.
	if totals.vcpuSeconds != 12 || totals.memoryMiBSeconds != 6144 {
		t.Fatalf("sub-second accumulation mismatch: %+v", totals)
	}

	// Advance across 10 full days + 500ms, then close and replay close 10 times.
	closeTime := base.Add(3*time.Second + 10*24*time.Hour + 500*time.Millisecond)
	for r := 0; r < 10; r++ {
		if err := f.s.tx(func(tx *storeTx) error {
			return f.s.metering.OnSandboxWindowClose(tx, b, "stopped", closeTime)
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Ticking a closed window must be a no-op.
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowTick(tx, b, closeTime.Add(time.Hour))
	}); err != nil {
		t.Fatal(err)
	}

	// Reopening the exact same (sandbox_id, generation, boot_id) after close must remain a no-op.
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowOpen(tx, b, closeTime.Add(2*time.Hour))
	}); err != nil {
		t.Fatal(err)
	}

	expectedSeconds := int64(3 + 10*86400)
	totals, err = readScopeBalances(f.s.store.db, "sandbox", b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if totals.vcpuSeconds != expectedSeconds*4 || totals.memoryMiBSeconds != expectedSeconds*2048 {
		t.Fatalf("cross-day totals mismatch: got %+v, want vcpu=%d mem=%d", totals, expectedSeconds*4, expectedSeconds*2048)
	}

	summary := buildMeteringSummary("sandbox", b.ID, time.Time{}, time.Time{}, totals)
	if summary.CPUHoursDisplay != "960.0033" || summary.MemoryGBHoursDisplay != "480.0016" || summary.NegativeBalance {
		t.Fatalf("unexpected cross-day display summary: %+v", summary)
	}
}

func TestMeteringNodeReportsEndToEndAndBackup(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	now := time.Now().UTC().Truncate(time.Second)
	f.s.now = func() time.Time { return now }
	op := f.create(n, "metered-vm", f.bob, "create-metered-vm")

	sendReport := func(rep protocol.Report) {
		t.Helper()
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", rep)
		if status != 200 {
			t.Fatalf("report failed %d: %s", status, body)
		}
	}

	rt := protocol.RuntimeState{ID: op.SandboxID, State: "running", BootID: "boot-1", Ready: true}
	// Ready result opens window.
	sendReport(protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: rt}}})
	// Duplicate result is a no-op.
	sendReport(protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: "succeeded", Runtime: rt}}})

	// Advance 900 seconds (15 minutes) and send running observation.
	now = now.Add(900 * time.Second)
	obs := protocol.Observation{SandboxID: op.SandboxID, Generation: 1, Revision: op.ExpectedRevision, Runtime: rt}
	sendReport(protocol.Report{Observations: []protocol.Observation{obs}})

	// Advance another 900 seconds and stop sandbox.
	now = now.Add(900 * time.Second)
	obs.Runtime.State, obs.Runtime.Ready = "stopped", false
	sendReport(protocol.Report{Observations: []protocol.Observation{obs}})
	// Replay stopped observation 5 times.
	for i := 0; i < 5; i++ {
		sendReport(protocol.Report{Observations: []protocol.Observation{obs}})
	}

	// Default spec uses 2 vCPU, 2048 MiB RAM; total 1800s -> 3600 vCPU-s (1.0000h), 3686400 MiB-s (1.0000 GB-h).
	status, body := f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=sandbox&scope_id="+op.SandboxID, "", nil)
	sum := decode[protocol.MeteringSummary](t, status, body, 200)
	if sum.CPUSeconds != 3600 || sum.CPUHoursDisplay != "1.0000" || sum.MemoryMiBSeconds != 3686400 || sum.MemoryGBHoursDisplay != "1.0000" || sum.NegativeBalance {
		t.Fatalf("unexpected e2e summary: %+v", sum)
	}

	// Verify portable backup and restore preserves metering windows, ledger, and balances.
	bundle := filepath.Join(t.TempDir(), "bundle")
	manifest, err := exportStore(f.s.store, f.cfg.StateDir, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Counts["metering_windows"] != 1 || manifest.Counts["metering_ledger"] != 4 || manifest.Counts["metering_balances"] < 6 {
		t.Fatalf("unexpected metering backup counts: %+v", manifest.Counts)
	}
	restoredDir := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreDatabaseToSQLite(bundle, restoredDir); err != nil {
		t.Fatal(err)
	}
	restored, err := openStore(restoredDir)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	restoredTotals, err := readScopeBalances(restored.db, "sandbox", op.SandboxID)
	if err != nil || restoredTotals.vcpuSeconds != 3600 || restoredTotals.memoryMiBSeconds != 3686400 {
		t.Fatalf("restored balances mismatch: %+v err=%v", restoredTotals, err)
	}
}

func TestMeteringUnexpectedRestartAndMultiGeneration(t *testing.T) {
	f := newFixture(t, "operator")
	now := time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }

	b := protocol.Sandbox{
		ID:         "sbx-gen",
		Project:    "poc",
		Owner:      "alice",
		NodeID:     "node-1",
		Generation: 1,
		BootID:     "boot-1",
		Resources:  protocol.Resources{VCPU: 2, MemoryMiB: 1024, GPU: &protocol.GPURequest{Count: 1, Isolation: "vfio"}},
	}

	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowOpen(tx, b, now)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(60 * time.Second)
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowClose(tx, b, "UnexpectedGuestRestart", now)
	}); err != nil {
		t.Fatal(err)
	}

	// Second generation opens a fresh window and accumulates cleanly.
	b.Generation = 2
	b.BootID = "boot-2"
	now = now.Add(10 * time.Second)
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowOpen(tx, b, now)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := f.s.tx(func(tx *storeTx) error {
		return f.s.metering.OnSandboxWindowClose(tx, b, "stopped", now)
	}); err != nil {
		t.Fatal(err)
	}

	totals, err := readScopeBalances(f.s.store.db, "sandbox", b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if totals.vcpuSeconds != 180 || totals.memoryMiBSeconds != 92160 || totals.gpuSeconds != 90 {
		t.Fatalf("unexpected multi-generation totals: %+v", totals)
	}
}

func TestMeteringUpgradedReadySandboxBackfillWindow(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	now := time.Now().UTC().Truncate(time.Second)
	f.s.now = func() time.Time { return now }

	// Seed a pre-upgrade already-running, ready sandbox with NO row in metering_windows.
	legacy := spec(n.ID, "legacy-ready")
	legacy.ID = "sbx-legacy-ready"
	legacy.Project = "poc"
	legacy.Owner = "bob"
	legacy.Desired = "running"
	legacy.Observed = "running"
	legacy.Readiness = "ready"
	legacy.Generation = 1
	legacy.Revision = 1
	legacy.BootID = "boot-legacy"
	if err := put(f.s.store.db, "sandbox", legacy.ID, legacy); err != nil {
		t.Fatal(err)
	}

	// Also seed a revoked sandbox that must never get a window backfilled.
	revoked := legacy
	revoked.ID = "sbx-legacy-revoked"
	revoked.Name = "legacy-revoked"
	revoked.AccessRevoked = true
	if err := put(f.s.store.db, "sandbox", revoked.ID, revoked); err != nil {
		t.Fatal(err)
	}

	sendObs := func(id, boot string) {
		t.Helper()
		obs := protocol.Observation{
			SandboxID:  id,
			Generation: 1,
			Revision:   1,
			Runtime:    protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: boot},
		}
		status, body := f.request(device, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Observations: []protocol.Observation{obs}})
		if status != 200 {
			t.Fatalf("report failed %d: %s", status, body)
		}
	}

	// First running observation triggers OnSandboxWindowTick (since wasReady == true) and backfills the window.
	sendObs(legacy.ID, "boot-legacy")
	sendObs(revoked.ID, "boot-legacy")

	var winCount int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM metering_windows WHERE sandbox_id=$1", legacy.ID).Scan(&winCount); err != nil || winCount != 1 {
		t.Fatalf("legacy window not backfilled: count=%d err=%v", winCount, err)
	}
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM metering_windows WHERE sandbox_id=$1", revoked.ID).Scan(&winCount); err != nil || winCount != 0 {
		t.Fatalf("revoked sandbox erroneously backfilled: count=%d err=%v", winCount, err)
	}

	// Next tick 60s later settles exact usage on the backfilled window.
	now = now.Add(60 * time.Second)
	sendObs(legacy.ID, "boot-legacy")

	totals, err := readScopeBalances(f.s.store.db, "sandbox", legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if totals.vcpuSeconds != 120 || totals.memoryMiBSeconds != 122880 {
		t.Fatalf("backfilled tick totals mismatch: %+v", totals)
	}
}

type windowInsertProbe struct {
	affected int64
}

type windowProbeConnector struct{ state *windowInsertProbe }

func (c windowProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return &windowProbeConn{state: c.state}, nil
}
func (c windowProbeConnector) Driver() driver.Driver { return windowProbeDriver{c.state} }

type windowProbeDriver struct{ state *windowInsertProbe }

func (d windowProbeDriver) Open(string) (driver.Conn, error) {
	return &windowProbeConn{state: d.state}, nil
}

type windowProbeConn struct{ state *windowInsertProbe }

func (*windowProbeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (*windowProbeConn) Close() error                        { return nil }
func (*windowProbeConn) Begin() (driver.Tx, error)           { return meteringProbeTx{}, nil }
func (c *windowProbeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(q, "INTO metering_windows") {
		return driver.RowsAffected(c.state.affected), nil
	}
	return driver.RowsAffected(1), nil
}
func (*windowProbeConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	// Always returns zero rows so business-key lookup after RowsAffected==0 fails confirmation.
	return &windowEmptyRows{}, nil
}

type windowEmptyRows struct{}

func (*windowEmptyRows) Columns() []string         { return make([]string, 14) }
func (*windowEmptyRows) Close() error              { return nil }
func (*windowEmptyRows) Next([]driver.Value) error { return io.EOF }

func TestMeteringWindowOpenZeroRowsWithoutBusinessKeyFails(t *testing.T) {
	pool := sql.OpenDB(windowProbeConnector{&windowInsertProbe{affected: 0}})
	defer pool.Close()
	db := &storeDB{pool: pool}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	m := &ledgerMetering{s: &Server{cfg: Config{Project: "poc"}, now: time.Now}}
	b := protocol.Sandbox{ID: "sbx-collision", Project: "poc", Owner: "alice", Generation: 1, BootID: "boot-1", Resources: protocol.Resources{VCPU: 2, MemoryMiB: 1024}}
	if err := m.OnSandboxWindowOpen(tx, b, time.Now().UTC()); err == nil {
		t.Fatal("expected error when RowsAffected==0 without matching (sandbox_id, generation, boot_id) row")
	}
}
