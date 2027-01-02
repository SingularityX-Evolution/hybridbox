package protocol

import (
	"encoding/json"
	"sort"
)

// LeaseEvidence also catches damaged bindings that cannot authorize cleanup.
func (b Sandbox) LeaseEvidence() bool {
	return b.LeaseExpired || b.WorkDiskPolicy != "" || b.LeaseTTLSeconds != 0 || b.LeaseID != "" || b.LeaseEpoch != 0 || !b.LeaseExpiresAt.IsZero() || b.LeasePhase != "" || b.WorkDiskState != "" || b.AlertCode != "" || b.TeardownReceipt != nil
}

type RollbackRequest struct {
	Snapshot        string `json:"snapshot,omitempty"`
	RuntimeSnapshot string `json:"runtime_snapshot,omitempty"`
}

type RollbackBlock struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Zero counts are evidence only when the corresponding scan succeeded.
type RollbackReport struct {
	BlockingCount int             `json:"blocking_count"`
	Code          string          `json:"code,omitempty"`
	Frozen        bool            `json:"frozen,omitempty"`
	Epoch         uint64          `json:"epoch,omitempty"`
	Snapshot      string          `json:"snapshot,omitempty"`
	Verified      bool            `json:"verified"`
	Leases        int             `json:"leases"`
	Nodes         int             `json:"nodes"`
	Blockers      []RollbackBlock `json:"blockers"`
}

func (r *RollbackReport) Block(id, reason string) {
	r.Code = "rollback_blocked"
	r.Verified = false
	r.BlockingCount++
	r.Blockers = append(r.Blockers, RollbackBlock{ID: id, Reason: reason})
}

func (r *RollbackReport) Err() error {
	if len(r.Blockers) == 0 {
		return nil
	}
	sort.Slice(r.Blockers, func(i, j int) bool {
		a, b := r.Blockers[i], r.Blockers[j]
		if a.ID == b.ID {
			return a.Reason < b.Reason
		}
		return a.ID < b.ID
	})
	return r
}

func (r *RollbackReport) Error() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// A runtime digest covers all records and both Lima inventories. Missing
// counters cannot be inferred from aggregate capacity (which includes legacy VMs).
type EphemeralUsage struct {
	Snapshot  string `json:"snapshot"`
	Slots     *int   `json:"slots"`
	DiskBytes *int64 `json:"disk_bytes"`
}
