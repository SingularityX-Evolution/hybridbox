package main

import "math"

// m2TimingSummary captures real phase durations recorded during a single
// runtime smoke run. Use scripts/benchmarks/m2_benchmark.py's
// extract_runtime_smoke_sample helper to convert this record into one hardware
// latency sample before combining it with full-copy, CoW, Warm Pool, dedup,
// and bidirectional restore evidence.
type m2TimingSummary struct {
	MeasurementMode string             `json:"measurement_mode"`
	Runtime         string             `json:"runtime"`
	Arch            string             `json:"arch"`
	TotalMS         float64            `json:"total_ms"`
	PhaseMS         map[string]float64 `json:"phase_ms"`
}

func summarizeEventTimings(runtimeName, arch string, events []event) m2TimingSummary {
	summary := m2TimingSummary{
		MeasurementMode: "hardware",
		Runtime:         runtimeName,
		Arch:            arch,
		PhaseMS:         make(map[string]float64, len(events)),
	}
	if len(events) < 2 {
		return summary
	}
	first := events[0].At
	last := events[len(events)-1].At
	if last.After(first) {
		summary.TotalMS = roundMillis(last.Sub(first).Seconds() * 1000)
	}
	for i := 1; i < len(events); i++ {
		delta := events[i].At.Sub(events[i-1].At).Seconds() * 1000
		if delta < 0 {
			delta = 0
		}
		summary.PhaseMS[events[i].Step] = roundMillis(delta)
	}
	return summary
}

func roundMillis(ms float64) float64 {
	return math.Round(ms*100) / 100
}
