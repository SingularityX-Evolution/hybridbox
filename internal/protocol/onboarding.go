package protocol

import (
	"fmt"
	"time"
)

// NodeLimits are installation-wide hard limits, not measurements of utilization.
// Zero never means unlimited. Existing legacy nodes need not populate them.
type NodeLimits struct {
	VMLimits
	MaxVCPU        int `json:"max_vcpu"`
	MaxMemoryMiB   int `json:"max_memory_mib"`
	MaxDiskGiB     int `json:"max_disk_gib"`
	MinFreeDiskGiB int `json:"min_free_disk_gib"`
	MaxVMs         int `json:"max_vms"`
}

func DefaultNodeLimits() NodeLimits {
	return NodeLimits{MaxVCPU: 4, MaxMemoryMiB: 4096, MaxDiskGiB: 20, MinFreeDiskGiB: 20, MaxVMs: 2}
}

func (v NodeLimits) Validate() error {
	if err := v.VMLimits.Validate(); err != nil {
		return err
	}
	if v.MaxVCPU < 1 || v.MaxVCPU > 1024 || v.MaxMemoryMiB < 256 || v.MaxMemoryMiB > 16*1024*1024 || v.MaxDiskGiB < 1 || v.MaxDiskGiB > 1024*1024 || v.MinFreeDiskGiB < 1 || v.MinFreeDiskGiB > 1024*1024 || v.MaxVMs < 1 || v.MaxVMs > 1024 {
		return fmt.Errorf("node limits must be positive and within supported bounds")
	}
	return nil
}

type EnrollmentSessionRequest struct {
	Project    string `json:"project,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

type EnrollmentClaimRequest struct {
	AttemptID string `json:"attempt_id"`
	Name      string `json:"name"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Hostname  string `json:"hostname"`
	CSR       string `json:"csr"`
}

type EnrollmentClaimSummary struct {
	AttemptID        string    `json:"attempt_id"`
	Name             string    `json:"name"`
	OS               string    `json:"os"`
	Arch             string    `json:"arch"`
	Hostname         string    `json:"hostname"`
	Fingerprint      string    `json:"fingerprint"`
	VerificationCode string    `json:"verification_code"`
	CreatedAt        time.Time `json:"created_at"`
}

// EnrollmentSession intentionally excludes CSRs and proof challenges. Public
// pairing IDs only identify a session; an authenticated owner approves a key.
type EnrollmentSession struct {
	ID                string                   `json:"id"`
	Project           string                   `json:"project"`
	CreatedBy         string                   `json:"created_by"`
	State             string                   `json:"state"`
	CreatedAt         time.Time                `json:"created_at"`
	ExpiresAt         time.Time                `json:"expires_at"`
	Claims            []EnrollmentClaimSummary `json:"claims"`
	ApprovedAttemptID string                   `json:"approved_attempt_id,omitempty"`
	NodeID            string                   `json:"node_id,omitempty"`
	Limits            NodeLimits               `json:"limits"`
	Node              *Node                    `json:"node,omitempty"`
}

type EnrollmentChallenge struct {
	SessionID        string    `json:"session_id"`
	AttemptID        string    `json:"attempt_id"`
	Challenge        string    `json:"challenge"`
	Fingerprint      string    `json:"fingerprint"`
	VerificationCode string    `json:"verification_code"`
	ExpiresAt        time.Time `json:"expires_at"`
	State            string    `json:"state"`
}

type EnrollmentApproveRequest struct {
	AttemptID   string     `json:"attempt_id"`
	Fingerprint string     `json:"fingerprint"`
	Limits      NodeLimits `json:"limits"`
}

type EnrollmentExchangeRequest struct {
	AttemptID string `json:"attempt_id"`
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

// EnrollmentProof is domain-separated from every other device operation. The
// signature is base64.StdEncoding encoded. Repeating it may only recover the
// exact same enrollment result; it never grants a different key or permission.
func EnrollmentProof(sessionID, attemptID, challenge string) []byte {
	return []byte("hybridbox/enrollment/v1\n" + sessionID + "\n" + attemptID + "\n" + challenge)
}

type EnrollmentExchangeResponse struct {
	State      string              `json:"state"`
	Enrollment *EnrollmentResponse `json:"enrollment,omitempty"`
	Limits     NodeLimits          `json:"limits"`
}

type DeviceRenewRequest struct {
	CSR string `json:"csr"`
}

type DeviceRenewResponse struct {
	Certificate string    `json:"certificate"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type NodeCapacity struct {
	TotalVCPU          int   `json:"total_vcpu"`
	TotalMemoryMiB     int   `json:"total_memory_mib"`
	AllocatedVCPU      int   `json:"allocated_vcpu"`
	AllocatedMemoryMiB int   `json:"allocated_memory_mib"`
	ReservedVCPU       int   `json:"reserved_vcpu"`
	ReservedMemoryMiB  int   `json:"reserved_memory_mib"`
	DiskFreeBytes      int64 `json:"disk_free_bytes"`
	ManagedDiskBytes   int64 `json:"managed_disk_bytes"`
	CommittedDiskBytes int64 `json:"committed_disk_bytes,omitempty"`
	ReservedDiskBytes  int64 `json:"reserved_disk_bytes"`
	RunningVMs         int   `json:"running_vms"`
	ReservedVMs        int   `json:"reserved_vms"`
}

type NodeStatus struct {
	EphemeralUsage             *EphemeralUsage      `json:"ephemeral_usage,omitempty"`
	EphemeralWorkDiskSupported bool                 `json:"ephemeral_work_disk_supported,omitempty"`
	WarmPool                   *WarmPoolStatus      `json:"warm_pool,omitempty"`
	CoWMode                    string               `json:"cow_mode,omitempty"`
	TransportPath              *TransportPathStatus `json:"transport_path,omitempty"`
	*NodeCapabilities
	Platform     string        `json:"platform"`
	Arch         string        `json:"arch"`
	AgentVersion string        `json:"agent_version"`
	Phase        string        `json:"phase"`
	Reason       string        `json:"reason,omitempty"`
	Environments []Environment `json:"environments"`
	Limits       NodeLimits    `json:"limits"`
	Capacity     NodeCapacity  `json:"capacity"`
	CheckedAt    time.Time     `json:"checked_at"`
}

type NodeSetupStatus struct {
	Stage     string    `json:"stage"`
	State     string    `json:"state"`
	Message   string    `json:"message,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NodeLeaseRequest struct {
	InstanceID string `json:"instance_id"`
}

type NodeLease struct {
	InstanceID string    `json:"instance_id"`
	Epoch      int64     `json:"epoch"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type NodeProbeRequest struct {
	SourcePeerKey string `json:"source_peer_key"`
	Nonce         string `json:"nonce"`
}

type NodeProbeResultRequest struct {
	GrantID string `json:"grant_id"`
	Nonce   string `json:"nonce"`
}
