package protocol

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

var publicStatusCode = regexp.MustCompile(`^[a-zA-Z0-9_-]{0,48}$`)

type EgressMode string

const (
	EgressModeDisabled EgressMode = "disabled"
	EgressModeHost     EgressMode = "host"
	EgressModeCreator  EgressMode = "creator"
)

const EgressModeRelay EgressMode = "relay"

func (m EgressMode) Tunnel() bool { return m == EgressModeCreator || m == EgressModeRelay }

type NodeRole string

const (
	NodeRoleCompute    NodeRole = "compute"
	NodeRoleEgressOnly NodeRole = "egress-only"
)

// Only publish state and short reason codes. Never copy upstream config or errors.
type EgressTunnelStatus struct {
	Mode      EgressMode `json:"mode"`
	State     string     `json:"state"`
	ProxyKind string     `json:"proxy_kind"`
	UpdatedAt time.Time  `json:"updated_at"`
	Reason    string     `json:"reason,omitempty"`
}

func (s EgressTunnelStatus) Validate() error {
	if s.Mode != "" && s.Mode != EgressModeHost && !s.Mode.Tunnel() && s.Mode != EgressModeDisabled {
		return errors.New("invalid tunnel mode")
	}
	switch s.State {
	case "", "connected", "disconnected", "revoked":
	default:
		return errors.New("invalid tunnel state")
	}
	switch s.ProxyKind {
	case "", "managed", "direct", "http", "https", "socks5":
	default:
		return errors.New("invalid proxy kind")
	}
	if !publicStatusCode.MatchString(s.Reason) {
		return errors.New("invalid tunnel reason")
	}
	return nil
}

func (s EgressTunnelStatus) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	type wire EgressTunnelStatus
	return json.Marshal(wire(s))
}

// CreatorSessionPath upgrades authenticated personal creators to a dedicated
// TLS connection. A legacy directory omits the capability.
const (
	CreatorSessionPath     = "/v1/egress/session"
	CreatorRegisterTimeout = 10 * time.Second
	CreatorKeepalive       = 2 * time.Second
	CreatorSessionTimeout  = 12 * time.Second
)

// CreatorReceipt is followed by empty binary keepalive/ack pairs.
type CreatorReceipt struct {
	Epoch  int64           `json:"epoch"`
	Status json.RawMessage `json:"status,omitempty"`
	Error  int             `json:"error,omitempty"`
}
