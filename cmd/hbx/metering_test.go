package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestMeteringHBXUsageAndLedger(t *testing.T) {
	now := time.Date(2026, 12, 21, 19, 45, 0, 0, time.UTC)
	var lastPath, lastQuery string
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastQuery = r.URL.RawQuery
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/metering/summary":
			_ = json.NewEncoder(w).Encode(protocol.MeteringSummary{
				Scope:                "user",
				ScopeID:              "bob",
				CPUSeconds:           45000,
				MemoryMiBSeconds:     7372800,
				RelayBytes:           65536,
				GPUSeconds:           1800,
				CPUHoursDisplay:      "12.5000",
				MemoryGBHoursDisplay: "2.0000",
				GPUHoursDisplay:      "0.5000",
				NegativeBalance:      false,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/metering/ledger":
			_ = json.NewEncoder(w).Encode([]protocol.MeteringLedgerEntry{
				{
					EntryID:        "mentry-hbx-1",
					IdempotencyKey: "win:mwin-1:vcpu_seconds:2000",
					ProjectID:      "poc",
					Subject:        "bob",
					SandboxID:      "sbx-1",
					MetricKind:     protocol.MetricVCPUSeconds,
					Delta:          45000,
					Source:         "window_tick",
					RecordedAt:     now,
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	// Default `hbx usage` queries summary and formats fixed-point display values.
	out, _, err := callRemoteCLI(cfg, []string{"usage", "-o", "text"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if lastPath != "/v1/metering/summary" {
		t.Fatalf("unexpected path %q", lastPath)
	}
	for _, want := range []string{"12.5000", "2.0000", "0.5000", "65536", "NEGATIVE BALANCE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage output missing %q:\n%s", want, out)
		}
	}

	// `hbx metering summary --scope sandbox --scope-id sbx-1 --json`
	out, _, err = callRemoteCLI(cfg, []string{"--json", "metering", "summary", "--scope", "sandbox", "--scope-id", "sbx-1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastQuery, "scope=sandbox") || !strings.Contains(lastQuery, "scope_id=sbx-1") {
		t.Fatalf("unexpected query %q", lastQuery)
	}
	var sum protocol.MeteringSummary
	if err := json.Unmarshal([]byte(out), &sum); err != nil || sum.CPUHoursDisplay != "12.5000" {
		t.Fatalf("unexpected summary JSON: %s err=%v", out, err)
	}

	// `hbx metering ledger`
	out, _, err = callRemoteCLI(cfg, []string{"metering", "ledger", "-o", "text", "--sandbox", "sbx-1", "--metric", "vcpu_seconds"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if lastPath != "/v1/metering/ledger" || !strings.Contains(lastQuery, "sandbox_id=sbx-1") || !strings.Contains(lastQuery, "metric_kind=vcpu_seconds") {
		t.Fatalf("unexpected ledger request: %s?%s", lastPath, lastQuery)
	}
	if !strings.Contains(out, "mentry-hbx-1") || !strings.Contains(out, "45000") {
		t.Fatalf("unexpected ledger table:\n%s", out)
	}

	// Invalid arguments rejected.
	for _, bad := range [][]string{
		{"usage", "--scope", "invalid"},
		{"metering", "ledger", "--limit", "0"},
		{"metering", "ledger", "--metric", "bad"},
		{"metering", "summary", "--from", "not-a-time"},
		{"metering", "adjust"},
	} {
		if _, _, err := callRemoteCLI(cfg, bad, ""); err == nil {
			t.Fatalf("accepted invalid args %v", bad)
		}
	}
}
