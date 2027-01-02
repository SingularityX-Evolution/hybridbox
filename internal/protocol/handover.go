package protocol

import "time"

// ReportReceipt is returned only after the report transaction commits.
type ReportReceipt struct {
	Accepted         bool      `json:"accepted"`
	NodeID           string    `json:"node_id"`
	InstanceID       string    `json:"instance_id"`
	LeaseEpoch       int64     `json:"lease_epoch"`
	LeaseExpiresAt   time.Time `json:"lease_expires_at"`
	ServerTime       time.Time `json:"server_time"`
	AccessLeaseEpoch int64     `json:"access_lease_epoch,omitempty"`
}

// The device certificate supplies the principal. The explicit binding also
// detects a supervisor pointed at another installation or control project.
type Handover struct {
	Project    string `json:"project"`
	NodeID     string `json:"node_id"`
	InstanceID string `json:"instance_id"`
	LeaseEpoch int64  `json:"lease_epoch"`
	AttemptID  string `json:"attempt_id"`
}

type PlannedRelease struct {
	RollbackRequest
	Handover
	Nonce string `json:"nonce"`
}

const MaxHandoverProbes = 3

const HandoverProbeActor = "handover:"
