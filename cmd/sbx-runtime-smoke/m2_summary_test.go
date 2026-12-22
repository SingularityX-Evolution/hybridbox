package main

import (
	"testing"
	"time"
)

func TestSummarizeEventTimings(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	events := []event{
		{Step: "probe", At: base},
		{Step: "create", At: base.Add(1450 * time.Millisecond)},
		{Step: "stop", At: base.Add(2200 * time.Millisecond)},
		{Step: "restart", At: base.Add(3100 * time.Millisecond)},
	}
	summary := summarizeEventTimings("mac-vz", "arm64", events)
	if summary.MeasurementMode != "hardware" {
		t.Fatalf("unexpected measurement mode: %q", summary.MeasurementMode)
	}
	if summary.TotalMS != 3100 {
		t.Fatalf("expected total 3100ms, got %v", summary.TotalMS)
	}
	if summary.PhaseMS["create"] != 1450 {
		t.Fatalf("expected create phase 1450ms, got %v", summary.PhaseMS["create"])
	}
	if summary.PhaseMS["restart"] != 900 {
		t.Fatalf("expected restart phase 900ms, got %v", summary.PhaseMS["restart"])
	}
}

func TestSummarizeEventTimingsEmptyOrSingle(t *testing.T) {
	summary := summarizeEventTimings("mac-vz", "arm64", []event{{Step: "probe", At: time.Now().UTC()}})
	if summary.TotalMS != 0 || len(summary.PhaseMS) != 0 {
		t.Fatalf("expected empty timing summary, got %+v", summary)
	}
}
