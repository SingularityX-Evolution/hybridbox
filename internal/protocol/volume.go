package protocol

import (
	"encoding/hex"
	"strings"
	"time"
)

const (
	VolumeRecoveryHeader = "X-HBX-BDS-Recovery"
	VolumeReplicaHeader  = "X-HBX-BDS-Replica"
	MaxVolumeBytes       = 1 << 40
	VolumeAvailable      = "available"
	VolumeAttached       = "attached"
	VolumeHibernated     = "hibernated"
)

type DurabilityMode string

const (
	LocalWAL      DurabilityMode = "local_wal"
	ReplicatedWAL DurabilityMode = "replicated_wal"
)

// Normalized also handles catalog rows created before durability selection.
func (d DurabilityMode) Normalized() DurabilityMode {
	if d == "" {
		return LocalWAL
	}
	return d
}

func (d DurabilityMode) Valid() bool {
	return d.Normalized() == LocalWAL || d == ReplicatedWAL
}

type Volume struct {
	Durability        DurabilityMode `json:"durability,omitempty"`
	ReplicaID         string         `json:"replica_id,omitempty"`
	ID                string         `json:"id"`
	Project           string         `json:"project"`
	Name              string         `json:"name"`
	Owner             string         `json:"owner"`
	SizeBytes         uint64         `json:"size_bytes"`
	State             string         `json:"state"`
	AttachedSandboxID string         `json:"attached_sandbox_id,omitempty"`
	AttachedNodeID    string         `json:"attached_node_id,omitempty"`
	NodeLeaseEpoch    int64          `json:"node_lease_epoch,omitempty"`
	WriterEpoch       uint64         `json:"writer_epoch"`
	Root              string         `json:"root"`
	Sequence          uint64         `json:"sequence"`
	Recovery          *VolumeLog     `json:"recovery,omitempty"`
	LeaseExpiresAt    time.Time      `json:"lease_expires_at"`
	Unsealed          bool           `json:"unsealed"`
}

type VolumeCreateRequest struct {
	Durability DurabilityMode `json:"durability,omitempty"`
	Name       string         `json:"name"`
	SizeBytes  uint64         `json:"size_bytes"`
}

func (r VolumeCreateRequest) Valid() bool {
	return r.Durability.Valid() && ValidID(r.Name) && r.SizeBytes > 0 && r.SizeBytes <= MaxVolumeBytes && r.SizeBytes%4096 == 0
}

func ValidVolumeID(id string) bool {
	return ValidID(id) && len(id) > 4 && strings.HasPrefix(id, "vol-")
}

// Empty identifies genesis. The all-zero digest is reserved by the block engine.
func ValidVolumeRoot(root string) bool {
	if root == "" {
		return true
	}
	if len(root) != 64 || root == strings.Repeat("0", 64) || root != strings.ToLower(root) {
		return false
	}
	_, err := hex.DecodeString(root)
	return err == nil
}

type VolumeRecovery struct {
	WriterEpoch uint64 `json:"writer_epoch"`
}

// VolumeLog is the bounded, ordered recovery suffix of Root. Sequence
// counts root publications independently of the last durable WAL frame.
type VolumeLog struct {
	WriterEpoch uint64   `json:"writer_epoch"`
	LastSeq     uint64   `json:"last_seq"`
	Chain       string   `json:"chain"`
	Segments    []string `json:"segments"`
}

// The authenticated node ID comes exclusively from the device certificate.
type VolumeLeaseRequest struct {
	ReplicaVersion     uint8      `json:"-"`
	ReplicaID          string     `json:"replica_id,omitempty"`
	InstanceID         string     `json:"instance_id"`
	NodeLeaseEpoch     int64      `json:"node_lease_epoch"`
	SandboxID          string     `json:"sandbox_id"`
	WriterEpoch        uint64     `json:"writer_epoch"`
	ExpectedParentRoot *string    `json:"expected_parent_root,omitempty"`
	NewRoot            string     `json:"new_root,omitempty"`
	ExpectedRoot       *string    `json:"expected_root,omitempty"`
	RecoveryVersion    uint8      `json:"-"` // negotiated in an HTTP header so legacy strict decoders can read claims
	ExpectedLogTip     *string    `json:"expected_log_tip,omitempty"`
	NewLog             *VolumeLog `json:"new_log,omitempty"`
}

type VolumeLeaseResponse struct {
	Volume
	// Only a new grant may initialize an empty WAL. An idempotent reply
	// permits recovery using an existing witness for this exact epoch.
	ReplicaVersion  uint8     `json:"replica_version,omitempty"`
	NewWriter       bool      `json:"new_writer,omitempty"`
	ServerTime      time.Time `json:"server_time"`
	RecoveryVersion uint8     `json:"recovery_version,omitempty"`
}
