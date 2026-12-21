package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func meteringSBXConfig(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "client.json")
	if err := client.Save(cfgPath, client.Config{URL: srv.URL, CAFile: ca, Token: "sbx-test-token"}); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func callSBXMetering(cfg string, args []string) (string, string, error) {
	var out, errout bytes.Buffer
	err := run(context.Background(), append([]string{"--config", cfg}, args...), strings.NewReader(""), &out, &errout)
	return out.String(), errout.String(), err
}

func TestMeteringSBXSummaryLedgerAndAdjust(t *testing.T) {
	now := time.Date(2026, 12, 21, 19, 30, 0, 0, time.UTC)
	var lastMethod, lastPath, lastQuery, lastIdem string
	var lastAdjBody struct {
		MetricKind string `json:"metric_kind"`
		Delta      int64  `json:"delta"`
		Subject    string `json:"subject"`
		SandboxID  string `json:"sandbox_id"`
	}

	cfg := meteringSBXConfig(t, func(w http.ResponseWriter, r *http.Request) {
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastQuery = r.URL.RawQuery
		lastIdem = r.Header.Get("Idempotency-Key")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/metering/summary":
			_ = json.NewEncoder(w).Encode(protocol.MeteringSummary{
				Scope:                "project",
				ScopeID:              "poc",
				CPUSeconds:           -3600,
				MemoryMiBSeconds:     3686400,
				RelayBytes:           2048,
				GPUSeconds:           0,
				CPUHoursDisplay:      "-1.0000",
				MemoryGBHoursDisplay: "1.0000",
				GPUHoursDisplay:      "0.0000",
				NegativeBalance:      true,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/metering/ledger":
			_ = json.NewEncoder(w).Encode([]protocol.MeteringLedgerEntry{
				{
					EntryID:        "mentry-1",
					IdempotencyKey: "adj:poc:rev-1",
					ProjectID:      "poc",
					Subject:        "bob",
					SandboxID:      "sbx-1",
					MetricKind:     protocol.MetricVCPUSeconds,
					Delta:          -3600,
					Source:         "adjustment",
					RecordedAt:     now,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/metering/adjustments":
			if err := json.NewDecoder(r.Body).Decode(&lastAdjBody); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(protocol.MeteringLedgerEntry{
				EntryID:        "mentry-2",
				IdempotencyKey: "adj:poc:key-00000001",
				ProjectID:      "poc",
				Subject:        "bob",
				SandboxID:      "sbx-1",
				MetricKind:     protocol.MetricVCPUSeconds,
				Delta:          -7200,
				Source:         "adjustment",
				RecordedAt:     now,
			})
		default:
			http.NotFound(w, r)
		}
	})

	// Table summary output.
	out, _, err := callSBXMetering(cfg, []string{"metering", "summary", "--scope", "project", "--scope-id", "poc"})
	if err != nil {
		t.Fatal(err)
	}
	if lastMethod != "GET" || lastPath != "/v1/metering/summary" || !strings.Contains(lastQuery, "scope=project") {
		t.Fatalf("unexpected request: %s %s?%s", lastMethod, lastPath, lastQuery)
	}
	for _, want := range []string{"-1.0000", "1.0000", "2048", "NEGATIVE BALANCE", "true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary output missing %q:\n%s", want, out)
		}
	}

	// JSON ledger output.
	out, _, err = callSBXMetering(cfg, []string{"--json", "metering", "ledger", "--metric", "vcpu_seconds", "--limit", "10"})
	if err != nil {
		t.Fatal(err)
	}
	var entries []protocol.MeteringLedgerEntry
	if err := json.Unmarshal([]byte(out), &entries); err != nil || len(entries) != 1 || entries[0].Delta != -3600 {
		t.Fatalf("unexpected ledger JSON: %s err=%v", out, err)
	}

	// Negative adjustment submission.
	out, _, err = callSBXMetering(cfg, []string{"--json", "metering", "adjust", "--metric", "vcpu_seconds", "--delta", "-7200", "--subject", "bob", "--sandbox", "sbx-1", "--idempotency-key", "key-00000001", "--reason", "manual reversal"})
	if err != nil {
		t.Fatal(err)
	}
	if lastMethod != "POST" || lastPath != "/v1/metering/adjustments" || lastIdem != "key-00000001" {
		t.Fatalf("unexpected adjust request: %s %s idem=%q", lastMethod, lastPath, lastIdem)
	}
	if lastAdjBody.Delta != -7200 || lastAdjBody.MetricKind != "vcpu_seconds" || lastAdjBody.Subject != "bob" || lastAdjBody.SandboxID != "sbx-1" {
		t.Fatalf("unexpected adjust body: %+v", lastAdjBody)
	}
	if !strings.Contains(out, `"delta":-7200`) {
		t.Fatalf("unexpected adjust output: %s", out)
	}

	// Reject invalid flags before network.
	for _, bad := range [][]string{
		{"metering", "summary", "--scope", "invalid"},
		{"metering", "ledger", "--metric", "unknown_metric"},
		{"metering", "adjust", "--metric", "vcpu_seconds", "--delta", "0"},
		{"metering", "bogus"},
	} {
		if _, _, err := callSBXMetering(cfg, bad); err == nil {
			t.Fatalf("accepted invalid args %v", bad)
		}
	}
}
