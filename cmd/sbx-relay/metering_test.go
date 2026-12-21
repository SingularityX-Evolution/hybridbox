package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestMeteringRelayReportingConfigurationAndDelivery(t *testing.T) {
	ctx := context.Background()

	// Disabled when neither flag is set.
	var emptyOpts transport.EdgeRelayOptions
	if err := configureRelayReporting(ctx, &emptyOpts); err != nil {
		t.Fatalf("empty config failed: %v", err)
	}
	if emptyOpts.RelayUsageSink != nil {
		t.Fatal("sink installed when reporting disabled")
	}

	const secretVal = "super-private-relay-token-998877"
	dir := t.TempDir()
	insecureFile := filepath.Join(dir, "insecure.secret")
	if err := os.WriteFile(insecureFile, []byte(secretVal+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	privateFile := filepath.Join(dir, "private.secret")
	if err := os.WriteFile(privateFile, []byte(secretVal+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Partial configuration rejected.
	for _, opts := range []transport.EdgeRelayOptions{
		{RelayReportURL: "https://control.example"},
		{RelayReportSecretFile: privateFile},
	} {
		if err := configureRelayReporting(ctx, &opts); err == nil {
			t.Fatalf("partial config accepted: %+v", opts)
		}
	}

	// Non-0600 secret file rejected without echoing secret content.
	badPermOpts := transport.EdgeRelayOptions{
		RelayReportURL:        "https://control.example",
		RelayReportSecretFile: insecureFile,
	}
	if err := configureRelayReporting(ctx, &badPermOpts); err == nil || strings.Contains(err.Error(), secretVal) {
		t.Fatalf("insecure secret file error unsafe or missing: %v", err)
	}

	// Non-loopback HTTP URL rejected.
	badURLOpts := transport.EdgeRelayOptions{
		RelayReportURL:        "http://control.example:8443",
		RelayReportSecretFile: privateFile,
	}
	if err := configureRelayReporting(ctx, &badURLOpts); err == nil {
		t.Fatal("non-loopback HTTP URL accepted")
	}

	// Valid loopback HTTP endpoint receives Bearer-authenticated RelayUsageReport JSON.
	var receivedAuth string
	var receivedPath string
	var receivedReport protocol.RelayUsageReport
	responseStatus := http.StatusCreated
	responseBody := `{"accepted":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedPath = r.URL.Path
		if responseStatus == http.StatusCreated && responseBody == `{"accepted":true}` {
			if err := json.NewDecoder(r.Body).Decode(&receivedReport); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(responseStatus)
		_, _ = w.Write([]byte(responseBody))
	}))
	defer srv.Close()

	opts := transport.EdgeRelayOptions{
		RelayReportURL:        srv.URL,
		RelayReportSecretFile: privateFile,
	}
	if err := configureRelayReporting(ctx, &opts); err != nil {
		t.Fatalf("configure failed: %v", err)
	}
	if opts.RelayUsageSink == nil {
		t.Fatal("RelayUsageSink was not injected")
	}

	now := time.Date(2026, 12, 21, 19, 0, 0, 0, time.UTC)
	want := protocol.RelayUsageReport{
		ReportID:    "relay-rep-42",
		RelayID:     "edge-1",
		PeerKey:     "nodekey:1234",
		SandboxID:   "sbx-abc",
		BytesUp:     4096,
		BytesDown:   8192,
		WindowStart: now.Add(-time.Minute),
		WindowEnd:   now,
	}
	if err := opts.RelayUsageSink(ctx, want); err != nil {
		t.Fatalf("sink delivery failed: %v", err)
	}
	if receivedPath != "/v1/metering/relay-reports" || receivedAuth != "Bearer "+secretVal {
		t.Fatalf("path=%q auth_match=%v", receivedPath, receivedAuth == "Bearer "+secretVal)
	}
	if receivedReport.ReportID != want.ReportID || receivedReport.SandboxID != want.SandboxID || receivedReport.BytesUp != want.BytesUp || receivedReport.BytesDown != want.BytesDown {
		t.Fatalf("report mismatch: got %+v want %+v", receivedReport, want)
	}

	// Upstream error body echoing the secret MUST never be reflected in the returned error.
	responseStatus = http.StatusForbidden
	responseBody = `{"code":"forbidden","message":"bad bearer ` + secretVal + `"}`
	if err := opts.RelayUsageSink(ctx, want); err == nil || strings.Contains(err.Error(), secretVal) || !strings.Contains(err.Error(), "403") {
		t.Fatalf("rejection error unsafe or missing status: %v", err)
	}

	// Invalid 2xx responses MUST be rejected (non-JSON, empty, accepted=false, trailing data, oversized).
	for name, badBody := range map[string]string{
		"empty":          "",
		"html_proxy":     "<html><body>OK</body></html>",
		"accepted_false": `{"accepted":false}`,
		"missing_flag":   `{"status":"ok"}`,
		"trailing_data":  `{"accepted":true}{"extra":1}`,
		"oversized":      `{"accepted":true,"pad":"` + strings.Repeat("a", maxRelayReportRespBytes) + `"}`,
	} {
		responseStatus = http.StatusOK
		responseBody = badBody
		if err := opts.RelayUsageSink(ctx, want); err == nil {
			t.Fatalf("2xx case %s unexpectedly succeeded", name)
		}
	}
}

func TestMeteringEdgePeerDeliveryAndDrain(t *testing.T) {
	peer := "nodekey:" + strings.Repeat("ab", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got protocol.RelayUsageReport
		if json.NewDecoder(r.Body).Decode(&got) != nil || got.PeerKey != peer || got.SandboxID != "" || got.BytesUp != 42 {
			t.Error("peer-only report changed")
		}
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("relay-test-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := transport.EdgeRelayOptions{RelayReportURL: srv.URL, RelayReportSecretFile: path}
	if err := configureRelayReporting(ctx, &opts); err != nil {
		t.Fatal(err)
	}
	report := protocol.RelayUsageReport{ReportID: "rur-periodic", PeerKey: peer, BytesUp: 42}
	if err := opts.RelayUsageSink(ctx, report); err != nil {
		t.Errorf("periodic: %v", err)
	}
	cancel()
	report.ReportID = "rur-final"
	if err := opts.RelayUsageSink(t.Context(), report); err != nil {
		t.Errorf("shutdown drain: %v", err)
	}
	if err := opts.RelayUsageSink(ctx, report); err == nil {
		t.Fatal("ignored cancelled delivery context")
	}
	report.PeerKey = ""
	if err := opts.RelayUsageSink(t.Context(), report); err == nil {
		t.Fatal("missing both identities")
	}
}

func TestMeteringRejectsMalformedUsageBeforeHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid usage reached HTTP")
	}))
	defer srv.Close()
	sink := newRelayUsageSink(srv.URL, "test-secret", srv.Client())
	for _, r := range []protocol.RelayUsageReport{
		{ReportID: "invalid", SandboxID: "../sbx", BytesDown: 1, PeerKey: "nodekey:" + strings.Repeat("ab", 32)},
		{ReportID: "empty", SandboxID: "sbx"},
		{ReportID: "peer-empty", PeerKey: "nodekey:" + strings.Repeat("ab", 32)},
	} {
		if err := sink(t.Context(), r); err == nil {
			t.Fatalf("accepted %s", r.ReportID)
		}
	}
}
