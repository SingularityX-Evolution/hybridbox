package protocol

import (
	"context"
	"regexp"
	"time"
)

const (
	Ephemeral        = "ephemeral"
	LeaseActive      = "active"
	LeaseTearingDown = "tearing_down"
	LeaseReleased    = "released"
	LeaseExpired     = "expired"
	LeaseQuarantined = "quarantined"
	DiskProvisioning = "provisioning"
	DiskAllocated    = "allocated"
	DiskDeleting     = "deleting"
	DiskDeleted      = "deleted"
	DiskRetained     = "quarantine_retained"
)

var leasePattern = regexp.MustCompile(`^lease-[0-9a-f]{24}$`)

func (b Sandbox) ExclusiveWorkDisk() bool {
	return b.Runtime == "mac-vz" && b.VolumeID == "" && b.VolumeWriterEpoch == 0 && b.VolumeDurability == "" && b.Capsule == nil && !b.HasLocality() && b.FromSnapshotID == "" && len(b.Mounts) == 0
}

// A policy string alone never authorizes disk creation or deletion.
func (b Sandbox) HasWorkDiskLease() bool {
	return b.WorkDiskPolicy == Ephemeral && b.ExclusiveWorkDisk() &&
		ValidID(b.ID) && ValidID(b.WorkDiskID) && ValidID(b.NodeID) && b.Project != "" && b.OrgID != "" && b.Owner != "" &&
		b.Generation > 0 && leasePattern.MatchString(b.LeaseID) && b.LeaseEpoch > 0 && !b.LeaseExpiresAt.IsZero()
}

// The operation remains the top-level create response for existing clients.
type CreateSandboxResponse struct {
	Operation
	WorkDiskID     string    `json:"work_disk_id,omitempty"`
	WorkDiskPolicy string    `json:"work_disk_policy,omitempty"`
	LeaseID        string    `json:"lease_id,omitempty"`
	LeaseEpoch     uint64    `json:"lease_epoch,omitempty"`
	LeaseExpiresAt time.Time `json:"lease_expires_at,omitzero"`
	LeasePhase     string    `json:"lease_phase,omitempty"`
	WorkDiskState  string    `json:"work_disk_state,omitempty"`
}

func (b Sandbox) LeaseSettled() bool {
	return b.LeasePhase == LeaseReleased || b.LeasePhase == LeaseExpired
}

type LeaseRequest struct {
	LeaseID            string `json:"lease_id"`
	ExpectedLeaseEpoch uint64 `json:"expected_lease_epoch"`
	TTLSeconds         int64  `json:"ttl_seconds,omitempty"`
}

// Omitted counts cannot be interpreted as zero. Only control fills quota state.
type TeardownReceipt struct {
	SandboxID                 string    `json:"sandbox_id"`
	SandboxGeneration         int64     `json:"sandbox_generation"`
	Project                   string    `json:"project"`
	NodeID                    string    `json:"node_id"`
	WorkDiskID                string    `json:"work_disk_id"`
	LimaInstanceName          string    `json:"lima_instance_name"`
	LimaDiskName              string    `json:"lima_disk_name"`
	LeaseID                   string    `json:"lease_id"`
	LeaseEpoch                uint64    `json:"lease_epoch"`
	VerifiedAt                time.Time `json:"verified_at"`
	ComputeAbsent             bool      `json:"compute_absent"`
	WorkDiskAbsent            bool      `json:"work_disk_absent"`
	NodeSlotContribution      *int      `json:"node_slot_contribution,omitempty"`
	NodeDiskContributionBytes *int64    `json:"node_disk_contribution_bytes,omitempty"`
	ProjectQuotaState         string    `json:"project_quota_state,omitempty"`
	AlertCode                 string    `json:"alert_code,omitempty"`
}

func (r TeardownReceipt) NodeReleased() bool {
	return r.AlertCode == "" && !r.VerifiedAt.IsZero() && r.ComputeAbsent && r.WorkDiskAbsent &&
		r.NodeSlotContribution != nil && *r.NodeSlotContribution == 0 &&
		r.NodeDiskContributionBytes != nil && *r.NodeDiskContributionBytes == 0
}

type EphemeralReclaimer interface {
	ReclaimEphemeral(context.Context, Sandbox) (*TeardownReceipt, error)
}
