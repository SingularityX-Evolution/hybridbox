package protocol

import (
	"encoding/json"
	"errors"
	"time"
)

type TransportPathKind string

const (
	TransportPathP2PDirect TransportPathKind = "p2p_direct"
	TransportPathDERPRelay TransportPathKind = "derp_relay"
	TransportPathUnknown   TransportPathKind = "unknown"
)

// FallbackReason is a public code, never a peer address or raw error.
type TransportPathStatus struct {
	HomeDERP        int               `json:"home_derp,omitempty"`
	PathSwitches    uint64            `json:"path_switches,omitempty"`
	HomeDERPChanges uint64            `json:"home_derp_changes,omitempty"`
	Kind            TransportPathKind `json:"kind"`
	STUNEnabled     bool              `json:"stun_enabled"`
	DERPRegionID    int               `json:"derp_region_id"`
	FallbackReason  string            `json:"fallback_reason,omitempty"`
	RTTMillis       int64             `json:"rtt_millis"`
	ObservedAt      time.Time         `json:"observed_at"`
}

func (s TransportPathStatus) Validate() error {
	switch s.Kind {
	case "", TransportPathP2PDirect, TransportPathDERPRelay, TransportPathUnknown:
	default:
		return errors.New("invalid transport path")
	}
	if !publicStatusCode.MatchString(s.FallbackReason) || s.RTTMillis < 0 || s.DERPRegionID < 0 || s.HomeDERP < 0 {
		return errors.New("invalid path metadata")
	}
	return nil
}

func (s TransportPathStatus) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	type wire TransportPathStatus
	return json.Marshal(wire(s))
}
