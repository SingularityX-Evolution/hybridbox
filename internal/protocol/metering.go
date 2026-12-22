package protocol

import "time"

type MetricKind string

const (
	MetricStorageMiBSeconds MetricKind = "storage_mib_seconds"
	MetricVCPUSeconds       MetricKind = "vcpu_seconds"
	MetricMemoryMiBSeconds  MetricKind = "memory_mib_seconds"
	MetricRelayBytes        MetricKind = "relay_bytes"
	MetricGPUSeconds        MetricKind = "gpu_seconds"
)

type MeteringLedgerEntry struct {
	EntryID        string     `json:"entry_id"`
	IdempotencyKey string     `json:"idempotency_key"`
	OrgID          string     `json:"org_id"`
	ProjectID      string     `json:"project_id"`
	Subject        string     `json:"subject"`
	SandboxID      string     `json:"sandbox_id"`
	NodeID         string     `json:"node_id"`
	MetricKind     MetricKind `json:"metric_kind"`
	Delta          int64      `json:"delta"`
	WindowStart    time.Time  `json:"window_start"`
	WindowEnd      time.Time  `json:"window_end"`
	Source         string     `json:"source"`
	RecordedAt     time.Time  `json:"recorded_at"`
}

type MeteringSummary struct {
	StorageMiBSeconds    int64     `json:"storage_mib_seconds,omitempty"`
	Scope                string    `json:"scope"`
	ScopeID              string    `json:"scope_id"`
	From                 time.Time `json:"from"`
	To                   time.Time `json:"to"`
	CPUSeconds           int64     `json:"vcpu_seconds"`
	MemoryMiBSeconds     int64     `json:"memory_mib_seconds"`
	RelayBytes           int64     `json:"relay_bytes"`
	GPUSeconds           int64     `json:"gpu_seconds"`
	CPUHoursDisplay      string    `json:"cpu_hours_display"`
	MemoryGBHoursDisplay string    `json:"memory_gb_hours_display"`
	GPUHoursDisplay      string    `json:"gpu_hours_display"`
	NegativeBalance      bool      `json:"negative_balance"`
}

type RelayUsageReport struct {
	ReportID    string    `json:"report_id"`
	RelayID     string    `json:"relay_id"`
	PeerKey     string    `json:"peer_key"`
	SandboxID   string    `json:"sandbox_id"`
	BytesUp     int64     `json:"bytes_up"`
	BytesDown   int64     `json:"bytes_down"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}
