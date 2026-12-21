package control

import (
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMeteringRelayReportsAuthAndIdempotency(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-secret-value-0123456789"

	n, device := f.readyNode()
	now := time.Now().UTC().Truncate(time.Second)
	f.s.now = func() time.Time { return now }
	op := f.create(n, "relay-vm", f.bob, "create-relay-vm")

	report := protocol.RelayUsageReport{
		ReportID:    "rep-001",
		RelayID:     "relay-edge-1",
		PeerKey:     "nodekey:abcdef",
		SandboxID:   op.SandboxID,
		BytesUp:     1048576,
		BytesDown:   2097152,
		WindowStart: now.Add(-time.Minute),
		WindowEnd:   now,
	}

	// Non-relayReporter identities MUST receive 403 (user owner, user operator, empty, wrong secret, node mTLS).
	for name, tc := range map[string]struct {
		client *http.Client
		token  string
	}{
		"empty":        {f.client, ""},
		"wrong_secret": {f.client, "wrong-secret"},
		"owner_user":   {f.client, f.alice},
		"operator":     {f.client, f.bob},
		"node_mtls":    {device, ""},
	} {
		status, body := f.request(tc.client, tc.token, "POST", "/v1/metering/relay-reports", "", report)
		if status != 403 {
			t.Fatalf("%s: status=%d want 403 body=%s", name, status, body)
		}
	}

	// Relay reporter credential cannot access user metering endpoints.
	for _, path := range []string{"/v1/metering/summary", "/v1/metering/ledger"} {
		status, _ := f.request(f.client, f.s.cfg.RelayReportSecret, "GET", path, "", nil)
		if status != 401 && status != 403 {
			t.Fatalf("relay secret accessed %s with status %d", path, status)
		}
	}

	// Replay the exact same RelayUsageReport 10 times; strictly 1 ledger entry & 1x balance.
	for i := 0; i < 10; i++ {
		status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", report)
		wantStatus := 201
		if i > 0 {
			wantStatus = 200
		}
		resp := decode[map[string]any](t, status, body, wantStatus)
		if resp["accepted"] != true || resp["duplicate"] != (i > 0) {
			t.Fatalf("iteration %d: unexpected resp %+v", i, resp)
		}
	}

	var count int
	if err := f.s.store.db.QueryRow("SELECT COUNT(*) FROM metering_ledger WHERE metric_kind='relay_bytes'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("relay ledger count=%d err=%v", count, err)
	}

	// Verify authoritative identity was filled from the stored sandbox.
	entry, found, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:rep-001:total")
	if err != nil || !found {
		t.Fatalf("ledger entry missing: found=%v err=%v", found, err)
	}
	if entry.ProjectID != "poc" || entry.Subject != "bob" || entry.SandboxID != op.SandboxID || entry.NodeID != n.ID || entry.Delta != 3145728 {
		t.Fatalf("unexpected authoritative relay entry: %+v", entry)
	}

	// Same ReportID with conflicting byte count must return 409.
	conflict := report
	conflict.BytesUp += 100
	if status, _ := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", conflict); status != 409 {
		t.Fatalf("conflicting report status=%d want 409", status)
	}

	// Reject unknown sandbox (404), negative bytes (400), oversized bytes (400), overflow (400), and invalid window (400).
	unknown := report
	unknown.ReportID = "rep-unknown"
	unknown.SandboxID = "sbx-missing"
	if status, _ := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", unknown); status != 404 {
		t.Fatalf("unknown sandbox status=%d want 404", status)
	}

	for name, bad := range map[string]protocol.RelayUsageReport{
		"zero_bytes":      {ReportID: "rep-zero", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 0, BytesDown: 0, WindowStart: now.Add(-time.Minute), WindowEnd: now},
		"negative":        {ReportID: "rep-neg", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: -1, BytesDown: 10, WindowStart: now.Add(-time.Minute), WindowEnd: now},
		"oversized":       {ReportID: "rep-big", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: maxRelayBytesPerWindow + 1, WindowStart: now.Add(-time.Minute), WindowEnd: now},
		"overflow":        {ReportID: "rep-ovf", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: math.MaxInt64, BytesDown: 1, WindowStart: now.Add(-time.Minute), WindowEnd: now},
		"missing_window":  {ReportID: "rep-nowin", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10},
		"epoch_zero":      {ReportID: "rep-ep0", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: time.UnixMilli(0).UTC(), WindowEnd: now},
		"bad_window":      {ReportID: "rep-win", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now, WindowEnd: now.Add(-time.Second)},
		"long_win":        {ReportID: "rep-lng", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-48 * time.Hour), WindowEnd: now},
		"future_skew_win": {ReportID: "rep-fut", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now, WindowEnd: now.Add(10 * time.Minute)},
	} {
		if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", bad); status != 400 {
			t.Fatalf("%s: status=%d want 400 body=%s", name, status, body)
		}
	}

	// Cumulative per-sandbox window cap blocks split-report bypass across distinct ReportIDs.
	const sixtyGiB int64 = 60 << 30
	const fiftyGiB int64 = 50 << 30
	split1 := protocol.RelayUsageReport{
		ReportID: "rep-split-1", RelayID: "relay-edge-1", SandboxID: op.SandboxID,
		BytesUp: sixtyGiB, WindowStart: now.Add(-2 * time.Minute), WindowEnd: now.Add(-time.Minute),
	}
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", split1); status != 201 {
		t.Fatalf("split1 status=%d body=%s", status, body)
	}
	// Replay split1 still succeeds idempotently (200) without tripping the cumulative cap.
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", split1); status != 200 {
		t.Fatalf("split1 replay status=%d body=%s", status, body)
	}
	// Second distinct report pushing cumulative bytes > 100 GiB in the same window MUST fail with 400.
	split2 := protocol.RelayUsageReport{
		ReportID: "rep-split-2", RelayID: "relay-edge-1", SandboxID: op.SandboxID,
		BytesUp: fiftyGiB, WindowStart: now.Add(-time.Minute), WindowEnd: now,
	}
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", split2); status != 400 {
		t.Fatalf("split2 bypass status=%d want 400 body=%s", status, body)
	}
}

func TestMeteringAPISummaryLedgerAdjustmentsAndIsolation(t *testing.T) {
	f := newFixture(t, "operator")
	n, _ := f.readyNode()
	now := time.Now().UTC().Truncate(time.Second)
	f.s.now = func() time.Time { return now }
	aliceOp := f.create(n, "alice-vm", f.alice, "create-alice-vm")
	bobOp := f.create(n, "bob-vm", f.bob, "create-bob-vm")

	// Record positive usage for alice and bob in project poc, plus a foreign project entry.
	seed := []protocol.MeteringLedgerEntry{
		{
			IdempotencyKey: "seed:alice:1",
			OrgID:          "org-poc",
			ProjectID:      "poc",
			Subject:        "alice",
			SandboxID:      aliceOp.SandboxID,
			NodeID:         n.ID,
			MetricKind:     protocol.MetricVCPUSeconds,
			Delta:          7200,
			WindowStart:    now.Add(-2 * time.Hour),
			WindowEnd:      now.Add(-time.Hour),
			Source:         "window_tick",
			RecordedAt:     now.Add(-time.Hour),
		},
		{
			IdempotencyKey: "seed:bob:1",
			OrgID:          "org-poc",
			ProjectID:      "poc",
			Subject:        "bob",
			SandboxID:      bobOp.SandboxID,
			NodeID:         n.ID,
			MetricKind:     protocol.MetricVCPUSeconds,
			Delta:          3600,
			WindowStart:    now.Add(-30 * time.Minute),
			WindowEnd:      now,
			Source:         "window_tick",
			RecordedAt:     now,
		},
		{
			IdempotencyKey: "seed:foreign:bob",
			OrgID:          "org-other",
			ProjectID:      "secondary",
			Subject:        "bob",
			SandboxID:      "sbx-foreign",
			NodeID:         "node-foreign",
			MetricKind:     protocol.MetricVCPUSeconds,
			Delta:          90000,
			WindowStart:    now.Add(-time.Hour),
			WindowEnd:      now,
			Source:         "window_tick",
			RecordedAt:     now,
		},
	}
	if err := f.s.tx(func(tx *storeTx) error {
		for _, e := range seed {
			if _, _, err := appendMeteringEntry(tx, e); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Operator bob can read his own user summary, strictly isolated to project poc (NOT secondary's 90000!).
	status, body := f.request(f.client, f.bob, "GET", "/v1/metering/summary", "", nil)
	bobSum := decode[protocol.MeteringSummary](t, status, body, 200)
	if bobSum.Scope != "user" || bobSum.ScopeID != "bob" || bobSum.CPUSeconds != 3600 || bobSum.CPUHoursDisplay != "1.0000" {
		t.Fatalf("bob summary mismatch: %+v", bobSum)
	}

	// Operator bob CANNOT read project summary, alice's user summary, or alice's unshared sandbox.
	for _, path := range []string{
		"/v1/metering/summary?scope=project",
		"/v1/metering/summary?scope=project&scope_id=poc",
		"/v1/metering/summary?scope=user&scope_id=alice",
		"/v1/metering/summary?scope=org&scope_id=org-poc",
		"/v1/metering/ledger?subject=alice",
	} {
		if st, _ := f.request(f.client, f.bob, "GET", path, "", nil); st != 403 {
			t.Fatalf("bob %s: status=%d want 403", path, st)
		}
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=sandbox&scope_id="+aliceOp.SandboxID, "", nil); st != 404 {
		t.Fatalf("bob unshared sandbox status=%d want 404", st)
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=sandbox&scope_id=sbx-foreign", "", nil); st != 404 {
		t.Fatalf("bob foreign sandbox status=%d want 404", st)
	}

	// Even when alice grants bob a view/use/manage share on alice's sandbox,
	// bob MUST NOT be able to read alice's sandbox usage summary or ledger.
	if st, b := f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+aliceOp.SandboxID+"/shares", "", map[string]string{"subject": "bob", "permission": "manage"}); st != 200 {
		t.Fatalf("share failed: %d %s", st, b)
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=sandbox&scope_id="+aliceOp.SandboxID, "", nil); st != 404 {
		t.Fatalf("bob read shared sandbox summary: status=%d want 404", st)
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/ledger?sandbox_id="+aliceOp.SandboxID, "", nil); st != 404 {
		t.Fatalf("bob read shared sandbox ledger: status=%d want 404", st)
	}

	// Non-owner reading own ledger never sees idempotency keys, while owner sees full keys.
	status, body = f.request(f.client, f.bob, "GET", "/v1/metering/ledger?sandbox_id="+bobOp.SandboxID, "", nil)
	bobLedger := decode[[]protocol.MeteringLedgerEntry](t, status, body, 200)
	if len(bobLedger) != 1 || bobLedger[0].Subject != "bob" || bobLedger[0].IdempotencyKey != "" {
		t.Fatalf("bob ledger leaked subject or idempotency key: %+v", bobLedger)
	}

	// Owner alice can read project summary (10800 = 7200 + 3600, excluding secondary) and bob's user summary.
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=project", "", nil)
	projSum := decode[protocol.MeteringSummary](t, status, body, 200)
	if projSum.CPUSeconds != 10800 || projSum.CPUHoursDisplay != "3.0000" || projSum.NegativeBalance {
		t.Fatalf("project summary mismatch: %+v", projSum)
	}
	if st, _ := f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=project&scope_id=secondary", "", nil); st != 403 {
		t.Fatalf("cross-project summary status=%d want 403", st)
	}

	// Time filtering: from = now - 10m returns only bob's 3600 entry.
	fromStr := now.Add(-10 * time.Minute).Format(time.RFC3339)
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=project&from="+fromStr, "", nil)
	filtered := decode[protocol.MeteringSummary](t, status, body, 200)
	if filtered.CPUSeconds != 3600 {
		t.Fatalf("time-filtered summary mismatch: %+v", filtered)
	}
	// Sub-millisecond from ceiling: bob's entry is at exact `now` (000ms), so from = now + 500µs must exclude it.
	subMSFrom := now.Add(500 * time.Microsecond).Format(time.RFC3339Nano)
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=project&from="+subMSFrom, "", nil)
	subMSSum := decode[protocol.MeteringSummary](t, status, body, 200)
	if subMSSum.CPUSeconds != 0 {
		t.Fatalf("sub-millisecond from included earlier entry: %+v", subMSSum)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/ledger?from="+subMSFrom, "", nil)
	subMSLedger := decode[[]protocol.MeteringLedgerEntry](t, status, body, 200)
	if len(subMSLedger) != 0 {
		t.Fatalf("sub-millisecond ledger from included earlier entry: %+v", subMSLedger)
	}

	// Adjustment validation: reject non-member subject, foreign node, sandbox mismatch, and extreme overflow DoS delta.
	for name, badAdj := range map[string]struct {
		body map[string]any
		want int
	}{
		"non_member_subject": {map[string]any{"idempotency_key": "adj-bad-member-1", "subject": "charlie", "metric_kind": "vcpu_seconds", "delta": -10}, 400},
		"unknown_node":       {map[string]any{"idempotency_key": "adj-bad-node-01", "subject": "bob", "node_id": "node-missing", "metric_kind": "vcpu_seconds", "delta": -10}, 404},
		"sandbox_subject":    {map[string]any{"idempotency_key": "adj-bad-sbxsub1", "subject": "alice", "sandbox_id": bobOp.SandboxID, "metric_kind": "vcpu_seconds", "delta": -10}, 400},
		"extreme_max_int64":  {map[string]any{"idempotency_key": "adj-bad-max64-1", "subject": "bob", "metric_kind": "vcpu_seconds", "delta": math.MaxInt64}, 400},
		"extreme_min_int64":  {map[string]any{"idempotency_key": "adj-bad-min64-1", "subject": "bob", "metric_kind": "vcpu_seconds", "delta": math.MinInt64}, 400},
		"above_cap":          {map[string]any{"idempotency_key": "adj-bad-cap0001", "subject": "bob", "metric_kind": "vcpu_seconds", "delta": maxAdjustmentVCPUSeconds + 1}, 400},
	} {
		if st, b := f.request(f.client, f.alice, "POST", "/v1/metering/adjustments", "", badAdj.body); st != badAdj.want {
			t.Fatalf("%s: status=%d want %d body=%s", name, st, badAdj.want, b)
		}
	}

	// Operator bob CANNOT submit adjustments (403).
	adjReq := map[string]any{
		"idempotency_key": "adj-reversal-001",
		"subject":         "bob",
		"sandbox_id":      bobOp.SandboxID,
		"metric_kind":     "vcpu_seconds",
		"delta":           -14400,
		"reason":          "runtime anomaly reversal",
	}
	if st, _ := f.request(f.client, f.bob, "POST", "/v1/metering/adjustments", "", adjReq); st != 403 {
		t.Fatalf("bob adjustment status=%d want 403", st)
	}

	// Owner alice submits negative adjustment; replay 10 times strictly records once.
	for i := 0; i < 10; i++ {
		st, b := f.request(f.client, f.alice, "POST", "/v1/metering/adjustments", "", adjReq)
		want := 201
		if i > 0 {
			want = 200
		}
		entry := decode[protocol.MeteringLedgerEntry](t, st, b, want)
		if entry.Delta != -14400 || entry.Source != "adjustment" {
			t.Fatalf("unexpected adjustment entry: %+v", entry)
		}
	}

	// Conflicting payload with same idempotency_key returns 409.
	conflictAdj := map[string]any{
		"idempotency_key": "adj-reversal-001",
		"subject":         "bob",
		"sandbox_id":      bobOp.SandboxID,
		"metric_kind":     "vcpu_seconds",
		"delta":           -9999,
	}
	if st, _ := f.request(f.client, f.alice, "POST", "/v1/metering/adjustments", "", conflictAdj); st != 409 {
		t.Fatalf("conflicting adjustment status=%d want 409", st)
	}

	// Project summary now reflects negative balance: 10800 - 14400 = -3600 (-1.0000h).
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=project", "", nil)
	negProj := decode[protocol.MeteringSummary](t, status, body, 200)
	if negProj.CPUSeconds != -3600 || negProj.CPUHoursDisplay != "-1.0000" || !negProj.NegativeBalance {
		t.Fatalf("negative project summary mismatch: %+v", negProj)
	}

	// Ledger endpoint returns strictly project-scoped entries and respects pagination.
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/ledger?limit=2&offset=0", "", nil)
	page1 := decode[[]protocol.MeteringLedgerEntry](t, status, body, 200)
	status, body = f.request(f.client, f.alice, "GET", "/v1/metering/ledger?limit=2&offset=2", "", nil)
	page2 := decode[[]protocol.MeteringLedgerEntry](t, status, body, 200)
	if len(page1) != 2 || len(page2) != 1 {
		t.Fatalf("unexpected ledger pagination lengths: %d, %d", len(page1), len(page2))
	}
	for _, e := range append(page1, page2...) {
		if e.ProjectID != "poc" {
			t.Fatalf("foreign project leaked into ledger: %+v", e)
		}
	}

	// Multi-project isolation: switch to twoProjects where bob is owner of "secondary" (not "poc").
	f.s.tenant = twoProjects{f.s.tenant}
	status, body = f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=project", "", nil)
	secSum := decode[protocol.MeteringSummary](t, status, body, 200)
	if secSum.ScopeID != "secondary" || secSum.CPUSeconds != 90000 {
		t.Fatalf("secondary project summary mismatch: %+v", secSum)
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=project&scope_id=poc", "", nil); st != 403 {
		t.Fatalf("secondary owner accessed poc summary: %d", st)
	}
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=sandbox&scope_id="+bobOp.SandboxID, "", nil); st != 404 {
		t.Fatalf("secondary owner accessed poc sandbox: %d", st)
	}
	status, body = f.request(f.client, f.bob, "GET", "/v1/metering/ledger", "", nil)
	secLedger := decode[[]protocol.MeteringLedgerEntry](t, status, body, 200)
	if len(secLedger) != 1 || secLedger[0].ProjectID != "secondary" {
		t.Fatalf("secondary ledger leaked poc entries: %+v", secLedger)
	}
}

type orgAwareTenant struct {
	tenantAuthorizer
	orgID string
}

func (o orgAwareTenant) AuthorizeActor(q querier, r *http.Request, a *actor, requestedProject string) error {
	if err := o.tenantAuthorizer.AuthorizeActor(q, r, a, requestedProject); err != nil {
		return err
	}
	a.orgID = o.orgID
	return nil
}

func TestMeteringOrgScopeIsolation(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.tenant = orgAwareTenant{tenantAuthorizer: f.s.tenant, orgID: "org-shared"}
	now := time.Now().UTC().Truncate(time.Second)

	if err := f.s.tx(func(tx *storeTx) error {
		for _, e := range []protocol.MeteringLedgerEntry{
			{
				IdempotencyKey: "org:poc:1",
				OrgID:          "org-shared",
				ProjectID:      "poc",
				Subject:        "alice",
				SandboxID:      "sbx-a",
				MetricKind:     protocol.MetricGPUSeconds,
				Delta:          3600,
				WindowStart:    now,
				WindowEnd:      now,
				Source:         "window_tick",
				RecordedAt:     now,
			},
			{
				IdempotencyKey: "org:other-project:1",
				OrgID:          "org-shared",
				ProjectID:      "other-project",
				Subject:        "charlie",
				SandboxID:      "sbx-b",
				MetricKind:     protocol.MetricGPUSeconds,
				Delta:          72000,
				WindowStart:    now,
				WindowEnd:      now,
				Source:         "window_tick",
				RecordedAt:     now,
			},
		} {
			if _, _, err := appendMeteringEntry(tx, e); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Owner queries org-shared: receives strictly current project's 3600 GPU-s, zero cross-project leakage.
	status, body := f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=org&scope_id=org-shared", "", nil)
	orgSum := decode[protocol.MeteringSummary](t, status, body, 200)
	if orgSum.Scope != "org" || orgSum.ScopeID != "org-shared" || orgSum.GPUSeconds != 3600 || orgSum.GPUHoursDisplay != "1.0000" {
		t.Fatalf("org summary mismatch: %+v", orgSum)
	}
	// Wrong org_id rejected.
	if st, _ := f.request(f.client, f.alice, "GET", "/v1/metering/summary?scope=org&scope_id=org-foreign", "", nil); st != 403 {
		t.Fatalf("wrong org status=%d want 403", st)
	}
	// Non-owner rejected.
	if st, _ := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=org&scope_id=org-shared", "", nil); st != 403 {
		t.Fatalf("operator org status=%d want 403", st)
	}
}
