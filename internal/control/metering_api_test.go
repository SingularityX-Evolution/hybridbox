package control

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/types/key"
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

	// Same ReportID with conflicting byte count OR modified WindowStart/WindowEnd must return 409.
	for name, conflict := range map[string]protocol.RelayUsageReport{
		"bytes": func() protocol.RelayUsageReport {
			c := report
			c.BytesUp += 100
			return c
		}(),
		"window_start": func() protocol.RelayUsageReport {
			c := report
			c.WindowStart = report.WindowStart.Add(-time.Second)
			return c
		}(),
		"window_end": func() protocol.RelayUsageReport {
			c := report
			c.WindowEnd = report.WindowEnd.Add(-time.Second)
			return c
		}(),
	} {
		if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", conflict); status != 409 {
			t.Fatalf("conflicting report (%s) status=%d want 409 body=%s", name, status, body)
		}
	}

	// Reject unknown sandbox (404), negative bytes (400), oversized bytes (400), overflow (400), and invalid windows (400).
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
		"zero_duration":   {ReportID: "rep-zdur", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-time.Minute), WindowEnd: now.Add(-time.Minute)},
		"sub_ms_duration": {ReportID: "rep-subms", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-time.Minute), WindowEnd: now.Add(-time.Minute + 500*time.Microsecond)},
		"bad_window":      {ReportID: "rep-win", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now, WindowEnd: now.Add(-time.Second)},
		"long_win":        {ReportID: "rep-lng", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-48 * time.Hour), WindowEnd: now},
		"future_1s_win":   {ReportID: "rep-fut1s", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-time.Minute), WindowEnd: now.Add(time.Second)},
		"stale_lookback":  {ReportID: "rep-stale", RelayID: "r1", SandboxID: op.SandboxID, BytesUp: 10, WindowStart: now.Add(-25 * time.Hour), WindowEnd: now.Add(-24 * time.Hour)},
	} {
		if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", bad); status != 400 {
			t.Fatalf("%s: status=%d want 400 body=%s", name, status, body)
		}
	}

	// Cumulative per-sandbox 24h cap blocks BOTH sequential AND out-of-order split-report bypasses.
	const sixtyGiB int64 = 60 << 30
	const fiftyGiB int64 = 50 << 30
	// Report newer window first: [now-1m, now] for 60 GiB.
	splitNewer := protocol.RelayUsageReport{
		ReportID: "rep-split-newer", RelayID: "relay-edge-1", SandboxID: op.SandboxID,
		BytesUp: sixtyGiB, WindowStart: now.Add(-time.Minute), WindowEnd: now,
	}
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", splitNewer); status != 201 {
		t.Fatalf("splitNewer status=%d body=%s", status, body)
	}
	// Replay splitNewer still succeeds idempotently (200) without tripping the cumulative cap.
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", splitNewer); status != 200 {
		t.Fatalf("splitNewer replay status=%d body=%s", status, body)
	}
	// Out-of-order earlier window with a gap: [now-61m, now-60m] for 50 GiB MUST be blocked (60+50 > 100 GiB within 24h)!
	splitOlderGap := protocol.RelayUsageReport{
		ReportID: "rep-split-older-gap", RelayID: "relay-edge-1", SandboxID: op.SandboxID,
		BytesUp: fiftyGiB, WindowStart: now.Add(-61 * time.Minute), WindowEnd: now.Add(-60 * time.Minute),
	}
	if status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", splitOlderGap); status != 400 {
		t.Fatalf("out-of-order split bypass status=%d want 400 body=%s", status, body)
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

func TestMeteringCrossProjectOrgBalanceIsolationAndHeadroom(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.tenant = orgAwareTenant{tenantAuthorizer: twoProjects{f.s.tenant}, orgID: "org-shared"}
	now := time.Now().UTC().Truncate(time.Second)

	// Push project "poc" right up to the safe adjustment headroom (MaxInt64/4).
	if err := f.s.tx(func(tx *storeTx) error {
		return applyBalanceDelta(tx, "project", "poc", protocol.MetricVCPUSeconds, maxAdjustmentAccumulatedAbs-100, 0)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.tx(func(tx *storeTx) error {
		return applyBalanceDelta(tx, "org", orgProjectBalanceScopeID("org-shared", "poc"), protocol.MetricVCPUSeconds, maxAdjustmentAccumulatedAbs-100, 0)
	}); err != nil {
		t.Fatal(err)
	}

	// Owner of "poc" (alice) tries to push an adjustment past safe headroom via HTTP API: rejected with 409!
	rawBody, err := json.Marshal(map[string]any{
		"idempotency_key": "adj-poc-headroom-1",
		"subject":         "alice",
		"metric_kind":     "vcpu_seconds",
		"delta":           200,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest("POST", f.http.URL+"/v1/metering/adjustments", bytes.NewReader(rawBody))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+f.alice)
	httpReq.Header.Set("X-HBX-Project", "poc")
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("adjustment past safe headroom status=%d want 409", resp.StatusCode)
	}

	// Even with "poc" at maxAdjustmentAccumulatedAbs, normal settlement & revocation on BOTH "secondary" (same org!) AND "poc" succeed 100%.
	for _, proj := range []struct {
		project, subject, sbx string
	}{
		{"secondary", "bob", "sbx-sec-1"},
		{"poc", "alice", "sbx-poc-1"},
	} {
		b := protocol.Sandbox{
			ID:         proj.sbx,
			OrgID:      "org-shared",
			Project:    proj.project,
			Owner:      proj.subject,
			NodeID:     "node-1",
			Generation: 1,
			BootID:     "boot-1",
			Desired:    "running",
			Observed:   "running",
			Readiness:  "ready",
			Resources:  protocol.Resources{VCPU: 4, MemoryMiB: 2048},
		}
		if err := f.s.tx(func(tx *storeTx) error {
			if err := f.s.metering.OnSandboxWindowOpen(tx, b, now); err != nil {
				return err
			}
			if err := f.s.metering.OnSandboxWindowTick(tx, b, now.Add(60*time.Second)); err != nil {
				return err
			}
			return f.s.metering.OnSandboxWindowClose(tx, b, "AccessRevoked", now.Add(120*time.Second))
		}); err != nil {
			t.Fatalf("project %s settlement/revocation blocked: %v", proj.project, err)
		}
	}

	// Confirm project "secondary" org summary reflects strictly secondary's 480 vCPU-s (4 vCPU * 120s), untouched by "poc".
	status, body := f.request(f.client, f.bob, "GET", "/v1/metering/summary?scope=org&scope_id=org-shared", "", nil)
	secOrg := decode[protocol.MeteringSummary](t, status, body, 200)
	if secOrg.CPUSeconds != 480 {
		t.Fatalf("secondary org balance contaminated by poc: %+v", secOrg)
	}
}

func TestMeteringEdgePeerAttribution(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-secret-value-0123456789"
	n, _ := f.readyNode()
	op := f.create(n, "peer-vm", f.bob, "create-peer-vm")
	other := f.create(n, "other-vm", f.alice, "create-other-vm")
	now := time.Now().UTC().Truncate(time.Millisecond)
	n.PeerKey = key.NewNode().Public().String()
	if err := put(f.s.store.db, "node", n.ID, n); err != nil {
		t.Fatal(err)
	}
	g := protocol.Grant{
		ID: "grant-edge", Project: "poc", Actor: "bob", Action: "exec", SourcePeerKey: key.NewNode().Public().String(),
		TargetSandboxID: op.SandboxID, TargetNodeID: n.ID, TargetGeneration: 1,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
	}
	save := func() {
		t.Helper()
		if err := put(f.s.store.db, "grant", g.ID, g); err != nil {
			t.Fatal(err)
		}
	}
	save()
	send := func(peer, id string, want int) {
		t.Helper()
		r := protocol.RelayUsageReport{ReportID: id, RelayID: "sbx-edge:relay.example", PeerKey: peer,
			BytesUp: 13, BytesDown: 29, WindowStart: now.Add(-time.Second), WindowEnd: now}
		status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", r)
		if status != want {
			t.Fatalf("%s: got %d, want %d: %s", id, status, want, body)
		}
		entry, found, err := getLedgerEntryByIdemKey(f.s.store.db, "relay:"+id+":total")
		if err != nil || found != (want < 300) || found && (entry.SandboxID != op.SandboxID || entry.Subject != "bob" || entry.ProjectID != "poc" || entry.Delta != 42) {
			t.Fatalf("unexpected entry %+v, found=%v err=%v", entry, found, err)
		}
	}
	send(g.SourcePeerKey, "rur-client", 201)
	send(g.SourcePeerKey, "rur-client", 200)
	send(n.PeerKey, "rur-server", 201)
	send(key.NewNode().Public().String(), "rur-unknown", 404)
	send("", "rur-empty", 400)
	g.ID, g.TargetSandboxID = "grant-other", other.SandboxID
	save()
	send(g.SourcePeerKey, "rur-ambiguous", 409)
	send(n.PeerKey, "rur-shared", 409)
	g.SourcePeerKey, g.ExpiresAt = key.NewNode().Public().String(), now.Add(-time.Second)
	save()
	send(g.SourcePeerKey, "rur-expired", 404)
	g.ExpiresAt, g.IssuedAt = now.Add(time.Minute), now.Add(-time.Millisecond)
	save()
	send(g.SourcePeerKey, "rur-partial", 404)
	g.IssuedAt, g.Project = now.Add(-time.Minute), "foreign"
	save()
	send(g.SourcePeerKey, "rur-foreign", 409)
	g.Project, g.TargetGeneration = "poc", 2
	save()
	send(g.SourcePeerKey, "rur-stale", 409)
	g.TargetGeneration = 1
	save()
	if err := put(f.s.store.db, "revoked-grant", g.ID, g.ID); err != nil {
		t.Fatal(err)
	}
	send(g.SourcePeerKey, "rur-revoked", 409)
}

func saveRelayObject(t *testing.T, f *fixture, kind, id string, value any) {
	t.Helper()
	if err := put(f.s.store.db, kind, id, value); err != nil {
		t.Fatal(err)
	}
}

func relayTestReport(peer string, start, end time.Time) protocol.RelayUsageReport {
	return protocol.RelayUsageReport{
		ReportID: protocol.NewID("rur"), RelayID: "edge", PeerKey: peer, BytesUp: 11, BytesDown: 23,
		WindowStart: start, WindowEnd: end,
	}
}

func checkRelayResponse(t *testing.T, f *fixture, report protocol.RelayUsageReport, want int, code string) protocol.MeteringLedgerEntry {
	t.Helper()
	status, body := f.request(f.client, f.s.cfg.RelayReportSecret, "POST", "/v1/metering/relay-reports", "", report)
	var resp struct {
		Code      string
		Accepted  bool
		Duplicate *bool
		Entry     protocol.MeteringLedgerEntry
	}
	if status != want || json.Unmarshal(body, &resp) != nil || resp.Code != code {
		t.Fatalf("report %s: got %d %s, want %d %q", report.ReportID, status, body, want, code)
	}
	if want < 300 && (!resp.Accepted || resp.Duplicate == nil || *resp.Duplicate != (want == 200) ||
		resp.Entry.Delta != report.BytesUp+report.BytesDown || resp.Entry.IdempotencyKey != "relay:"+report.ReportID+":total") {
		t.Fatalf("bad receipt: %s", body)
	}
	return resp.Entry
}

func TestMeteringRelayRenewalAndDurableReplay(t *testing.T) {
	f, box, g := renewalFixture(t)
	f.s.cfg.RelayReportSecret = "relay-test-secret"
	renew := g.IssuedAt.Add(4 * time.Minute)
	renewalTime(t, f, g, renew)
	r := relayTestReport(g.SourcePeerKey, g.IssuedAt.Add(5*time.Second), renew.Add(-5*time.Second))
	entry := checkRelayResponse(t, f, r, 201, "")
	replay := func() {
		t.Helper()
		if got := checkRelayResponse(t, f, r, 200, ""); got != entry {
			t.Fatal("replay changed the original entry")
		}
	}
	status, body := requestRenewal(f, g)
	decode[protocol.SignedGrant](t, status, body, 200)
	replay()
	renewalTime(t, f, g, renew.Add(time.Minute))
	checkRelayResponse(t, f, relayTestReport(g.SourcePeerKey, renew.Add(-15*time.Second), renew.Add(15*time.Second)), 201, "")
	checkRelayResponse(t, f, relayTestReport(g.SourcePeerKey, r.WindowStart, r.WindowEnd), 201, "")
	renewalTime(t, f, g, renew.Add(10*time.Minute))
	replay()
	saveRelayObject(t, f, "revoked-grant", g.ID, g.ID)
	replay()
	box.Generation++
	saveRelayObject(t, f, "sandbox", box.ID, box)
	replay()
	if _, err := f.s.store.db.Exec("DELETE FROM objects WHERE kind='sandbox' AND id=$1", box.ID); err != nil {
		t.Fatal(err)
	}
	replay()
	renewalTime(t, f, g, renew.Add(25*time.Hour))
	replay()
	for _, change := range []func(*protocol.RelayUsageReport){
		func(v *protocol.RelayUsageReport) { v.PeerKey = key.NewNode().Public().String() },
		func(v *protocol.RelayUsageReport) { v.BytesUp, v.BytesDown = v.BytesDown, v.BytesUp },
		func(v *protocol.RelayUsageReport) { v.SandboxID = box.ID },
		func(v *protocol.RelayUsageReport) { v.WindowStart = v.WindowStart.Add(time.Millisecond) },
		func(v *protocol.RelayUsageReport) { v.WindowEnd = v.WindowEnd.Add(time.Millisecond) },
	} {
		other := r
		change(&other)
		checkRelayResponse(t, f, other, 409, "idempotency_conflict")
	}
	replay()
}

func TestMeteringRelayAtomicFingerprintAndLegacy(t *testing.T) {
	f, box, g := renewalFixture(t)
	f.s.cfg.RelayReportSecret = "relay-test-secret"
	r := relayTestReport(g.SourcePeerKey, g.IssuedAt.Add(-time.Minute), g.IssuedAt)
	r.SandboxID = box.ID
	db := f.s.store.db
	if _, err := db.Exec("CREATE TRIGGER fail_fingerprint BEFORE INSERT ON objects WHEN NEW.kind='relay-report-idem' BEGIN SELECT RAISE(ABORT,'injected failure'); END"); err != nil {
		t.Fatal(err)
	}
	checkRelayResponse(t, f, r, 500, "internal")
	if _, found, err := getLedgerEntryByIdemKey(db, "relay:"+r.ReportID+":total"); err != nil || found {
		t.Fatalf("ledger survived fingerprint failure: %v", err)
	}
	if _, err := db.Exec("DROP TRIGGER fail_fingerprint"); err != nil {
		t.Fatal(err)
	}
	checkRelayResponse(t, f, r, 201, "")
	changed := r
	changed.BytesUp, changed.BytesDown = r.BytesDown, r.BytesUp
	checkRelayResponse(t, f, changed, 409, "idempotency_conflict")
	if _, err := db.Exec("DELETE FROM objects WHERE kind='relay-report-idem' AND id=$1", r.ReportID); err != nil {
		t.Fatal(err)
	}
	checkRelayResponse(t, f, r, 200, "")
	changed.BytesUp++
	checkRelayResponse(t, f, changed, 409, "idempotency_conflict")
}

func TestMeteringRelayRevokedOverlap(t *testing.T) {
	f, b, g := renewalFixture(t)
	f.s.cfg.RelayReportSecret = "relay-test-secret"
	renewalTime(t, f, g, g.IssuedAt.Add(time.Minute))
	n, err := get[protocol.Node](f.s.store.db, "node", b.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	poison := g
	poison.ID = "grant-a-revoked"
	saveRelayObject(t, f, "revoked-grant", poison.ID, poison.ID)
	for _, other := range []bool{false, true} {
		want, code := 201, ""
		if other {
			poison.TargetSandboxID = "other-sandbox"
			want, code = 409, "relay_attribution"
		}
		saveRelayObject(t, f, "grant", poison.ID, poison)
		for _, peer := range []string{g.SourcePeerKey, n.PeerKey} {
			checkRelayResponse(t, f, relayTestReport(peer, g.IssuedAt.Add(time.Second), g.IssuedAt.Add(2*time.Second)), want, code)
		}
	}
	poison.TargetSandboxID = g.TargetSandboxID
	saveRelayObject(t, f, "grant", poison.ID, poison)
	saveRelayObject(t, f, "revoked-grant", g.ID, g.ID)
	checkRelayResponse(t, f, relayTestReport(g.SourcePeerKey, g.IssuedAt.Add(time.Second), g.IssuedAt.Add(2*time.Second)), 409, "relay_attribution")
}

func TestMeteringRelayEgressIntervalUnion(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-test-secret"
	n, _ := f.readyNode()
	op := f.create(n, "egress", f.bob, "create-egress")
	n.PeerKey = key.NewNode().Public().String()
	saveRelayObject(t, f, "node", n.ID, n)
	now := time.Now().UTC().Truncate(time.Millisecond)
	mid := now.Add(-time.Minute)
	g := protocol.Grant{
		ID: "grant-z", Project: "poc", Action: "egress", SourcePeerKey: n.PeerKey, SourceNodeID: n.ID,
		TargetSandboxID: op.SandboxID, TargetNodeID: "creator", TargetGeneration: 1,
		IssuedAt: mid.Add(-2 * time.Minute), ExpiresAt: mid,
	}
	saveRelayObject(t, f, "grant", g.ID, g)
	g.ID = "grant-a"
	for _, gap := range []time.Duration{-10 * time.Second, 0, time.Millisecond} {
		g.IssuedAt = mid.Add(gap)
		g.ExpiresAt = g.IssuedAt.Add(2 * time.Minute)
		saveRelayObject(t, f, "grant", g.ID, g)
		r := relayTestReport(n.PeerKey, mid.Add(-15*time.Second), mid.Add(15*time.Second))
		if gap > 0 {
			checkRelayResponse(t, f, r, 404, "not_found")
		} else if got := checkRelayResponse(t, f, r, 201, ""); got.NodeID != n.ID || got.SandboxID != op.SandboxID {
			t.Fatal("egress attributed to wrong host")
		}
	}
}

func TestMeteringRelayLinkBinding(t *testing.T) {
	f := newFixture(t, "operator")
	f.s.cfg.RelayReportSecret = "relay-test-secret"
	src := protocol.Node{ID: "node-src", Project: "poc", PeerKey: key.NewNode().Public().String()}
	dst := protocol.Node{ID: "node-dst", Project: "poc", PeerKey: key.NewNode().Public().String()}
	a := protocol.Sandbox{ID: "source", Project: "poc", Owner: "alice", NodeID: src.ID, Generation: 7}
	b := protocol.Sandbox{ID: "dest", Project: "poc", Owner: "bob", NodeID: dst.ID, Generation: 3}
	saveRelayObject(t, f, "node", src.ID, src)
	saveRelayObject(t, f, "node", dst.ID, dst)
	saveRelayObject(t, f, "sandbox", a.ID, a)
	saveRelayObject(t, f, "sandbox", b.ID, b)
	now := time.Now().UTC().Truncate(time.Millisecond)
	g := protocol.Grant{
		ID: "grant-link", Project: "poc", Action: "connect", LinkID: "link", SourcePeerKey: src.PeerKey,
		SourceNodeID: src.ID, SourceSandboxID: a.ID, SourceGeneration: a.Generation,
		TargetNodeID: dst.ID, TargetSandboxID: b.ID, TargetGeneration: b.Generation,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
	}
	saveRelayObject(t, f, "grant", g.ID, g)
	report := func(peer string) protocol.RelayUsageReport {
		return relayTestReport(peer, now.Add(-time.Second), now)
	}
	original := report(src.PeerKey)
	for peer, box := range map[string]protocol.Sandbox{src.PeerKey: a, dst.PeerKey: b} {
		got := checkRelayResponse(t, f, report(peer), 201, "")
		if got.SandboxID != box.ID || got.Subject != box.Owner || got.NodeID != box.NodeID {
			t.Fatalf("wrong link attribution: %+v", got)
		}
	}
	checkRelayResponse(t, f, original, 201, "")
	a.Generation++
	saveRelayObject(t, f, "sandbox", a.ID, a)
	checkRelayResponse(t, f, report(src.PeerKey), 409, "relay_attribution")
	g.SourceGeneration, g.TargetNodeID, b.NodeID = a.Generation, src.ID, src.ID
	saveRelayObject(t, f, "sandbox", b.ID, b)
	saveRelayObject(t, f, "grant", g.ID, g)
	checkRelayResponse(t, f, report(src.PeerKey), 409, "relay_attribution")
	src.PeerKey = key.NewNode().Public().String()
	saveRelayObject(t, f, "node", src.ID, src)
	checkRelayResponse(t, f, original, 200, "")
}

func TestMeteringRelayDisabledTenant(t *testing.T) {
	for _, kind := range []string{"projects", "orgs"} {
		t.Run(kind, func(t *testing.T) {
			f := tenantFixture(t, protocol.RegistrationOpen, protocol.QuotaSpec{})
			f.s.cfg.RelayReportSecret = "relay-test-secret"
			n, _ := f.readyNode()
			op := f.create(n, "disabled", f.bob, "create-disabled")
			n.PeerKey = key.NewNode().Public().String()
			saveRelayObject(t, f, "node", n.ID, n)
			now := time.Now().UTC().Truncate(time.Millisecond)
			g := protocol.Grant{
				ID: "grant-old", Action: "exec", Project: "poc", Actor: "bob", SourcePeerKey: key.NewNode().Public().String(),
				TargetNodeID: n.ID, TargetSandboxID: op.SandboxID, TargetGeneration: 1,
				IssuedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute),
			}
			saveRelayObject(t, f, "grant", g.ID, g)
			reports := []protocol.RelayUsageReport{
				relayTestReport(g.SourcePeerKey, g.IssuedAt, g.ExpiresAt),
				relayTestReport(n.PeerKey, g.IssuedAt, g.ExpiresAt),
				relayTestReport("", g.IssuedAt, g.ExpiresAt),
			}
			reports[2].SandboxID = op.SandboxID
			for _, r := range reports {
				checkRelayResponse(t, f, r, 201, "")
			}
			tenantCall(t, f, f.alice, "poc", "DELETE", "/v1/"+kind+"/poc", nil, 200)
			for _, r := range reports {
				checkRelayResponse(t, f, r, 200, "")
				r.ReportID = protocol.NewID("rur")
				checkRelayResponse(t, f, r, 409, "relay_attribution")
			}
		})
	}
}

func TestMeteringRelayIssueQuery(t *testing.T) {
	query, args := mysqlStatement(relayIssueSQL, []any{"grant-one"})
	if query != "SELECT MIN(time) FROM audit WHERE action='connection.issue' AND target=?" || len(args) != 1 || args[0] != "grant-one" {
		t.Fatalf("unexpected translation %q %v", query, args)
	}
}

func TestMeteringRelayConcurrentReplayAndRestart(t *testing.T) {
	f, box, g := renewalFixture(t)
	f.cfg.RelayReportSecret = "relay-secret-value-0123456789"
	f.s.cfg.RelayReportSecret = f.cfg.RelayReportSecret
	r := relayTestReport(g.SourcePeerKey, g.IssuedAt.Add(-time.Minute), g.IssuedAt)
	r.SandboxID = box.ID
	swapped := r
	swapped.BytesUp, swapped.BytesDown = r.BytesDown, r.BytesUp
	handler := f.s.Handler()
	start := make(chan struct{})
	results := make(chan int, 12)
	for i := 0; i < cap(results); i++ {
		report := r
		if i%2 == 1 {
			report = swapped
		}
		payload, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			req := httptest.NewRequest("POST", "/v1/metering/relay-reports", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer "+f.cfg.RelayReportSecret)
			w := httptest.NewRecorder()
			<-start
			handler.ServeHTTP(w, req)
			results <- w.Code
		}()
	}
	close(start)
	count := map[int]int{}
	for range cap(results) {
		count[<-results]++
	}
	if count[201] != 1 || count[200] != 5 || count[409] != 6 {
		t.Fatalf("unexpected concurrent receipts: %v", count)
	}
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	saved, err := get[relayReportIdem](f.s.store.db, "relay-report-idem", r.ReportID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.BytesUp == swapped.BytesUp {
		r, swapped = swapped, r
	}
	checkRelayResponse(t, f, r, 200, "")
	checkRelayResponse(t, f, swapped, 409, "idempotency_conflict")
	tenantCount(t, f, "SELECT COUNT(*) FROM metering_ledger WHERE metric_kind='relay_bytes'", 1)
}
