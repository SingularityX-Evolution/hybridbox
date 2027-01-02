package upgrader

import (
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/mod/semver"
)

func (t Target) userRole() bool {
	return t.Scope == "user" && (t.Role == "daemon" || t.Role == "cli" || t.Role == "agent" && t.Channel == "stable" && t.OS != "windows")
}

// Binding is captured from the process being drained, never from the
// candidate. A rollback must also clear the last attempted generation.
type AgentTransition struct {
	Old          protocol.Handover `json:"old"`
	Transport    bool              `json:"transport"`
	LastInstance string            `json:"last_instance"`
	LastEpoch    int64             `json:"last_epoch"`
}

type AgentCycle struct {
	Binding       protocol.Handover
	Receipt       protocol.ReportReceipt
	CommandsEpoch int64
	EventsSynced  bool
	Transport     bool
	Probed        bool
	Mode          component.Mode
}

func (c AgentCycle) Valid() bool {
	return c.CommandsEpoch == c.Binding.LeaseEpoch && c.EventsSynced && c.ReceiptMatches()
}
func (c AgentCycle) ReceiptMatches() bool {
	b, r := c.Binding, c.Receipt
	if !protocol.ValidID(b.NodeID) || !protocol.ValidID(b.InstanceID) || !r.Accepted || r.ServerTime.IsZero() || r.NodeID != b.NodeID {
		return false
	}
	if b.LeaseEpoch == 0 {
		return r.InstanceID == "" && r.LeaseEpoch == 0
	}
	return b.LeaseEpoch > 0 && protocol.ValidID(b.Project) && r.InstanceID == b.InstanceID && r.LeaseEpoch == b.LeaseEpoch && r.LeaseExpiresAt.Sub(r.ServerTime) > 20*time.Second && r.LeaseExpiresAt.Sub(r.ServerTime) <= 30*time.Second
}

// Security authorization is a separate signed decision. The presence of a
// mandatory revocation envelope alone does not make a release a security fix.
func (s *StateStore) AgentAllowed(st *State, mode component.Mode, now time.Time) bool {
	if st.Target.Role != "agent" || st.blocked(st.Highest.Digest) || now.Before(st.LastVerified) || !now.Before(st.Journal.Expires) || mode != component.Security && mode != component.AutoMinor {
		return false
	}
	old, next := st.Current.Version, st.Highest.Version
	if semver.Prerelease(next) != "" || semver.Prerelease(old) != "" || semver.Major(old) != semver.Major(next) || semver.Major(old) == "v0" && semver.MajorMinor(old) != semver.MajorMinor(next) {
		return false
	}
	raw, e := s.read("release.json")
	if e != nil || sum(raw) != st.Journal.Bundle {
		return false
	}
	_, m, a, e := verifyBundle(raw, st.Root, st.Target, now, true)
	return e == nil && m.release() == st.Highest && (mode == component.AutoMinor || a.SecurityFix)
}

func (s *StateStore) FenceAgent(st *State, c AgentCycle, now time.Time) error {
	if !c.Valid() || c.Binding.AttemptID != st.Journal.Attempt || !s.AgentAllowed(st, c.Mode, now) || s.CanSwitch(st, now) != nil {
		return ErrRecovery
	}
	return s.guarded(st, func() error {
		st.Journal.Agent = &AgentTransition{Old: c.Binding, Transport: c.Transport, LastInstance: c.Binding.InstanceID, LastEpoch: c.Binding.LeaseEpoch}
		return s.save(st)
	})
}

func (s *StateStore) BindAgent(st *State, id Identity, c AgentCycle) (*Trial, error) {
	a, b := st.Journal.Agent, c.Binding
	if st.Target.Role != "agent" || a == nil || !c.Valid() || id.Instance != b.InstanceID || b.InstanceID == a.Old.InstanceID || b.InstanceID == a.LastInstance || b.NodeID != a.Old.NodeID || b.Project != a.Old.Project || b.AttemptID != a.Old.AttemptID || a.Transport != c.Transport ||
		(a.Old.LeaseEpoch == 0) != (b.LeaseEpoch == 0) || b.LeaseEpoch != 0 && b.LeaseEpoch <= a.LastEpoch {
		return nil, ErrUnhealthy
	}
	next := *a
	next.LastInstance, next.LastEpoch = b.InstanceID, b.LeaseEpoch
	return s.bind(st, id, 20*time.Second, &next)
}

func (t *Trial) AgentHeartbeat(id Identity, seq uint64, at Stamp, c AgentCycle) error {
	a, b := t.agent, c.Binding
	if a == nil || !c.Valid() || b.NodeID != a.Old.NodeID || b.Project != a.Old.Project || b.InstanceID != a.LastInstance || b.LeaseEpoch != a.LastEpoch || b.AttemptID != a.Old.AttemptID || a.Transport != c.Transport || !c.Receipt.ServerTime.After(t.serverTime) ||
		b.LeaseEpoch > 0 && a.Transport && (!c.Probed || seq > 1 && c.Receipt.AccessLeaseEpoch != b.LeaseEpoch) {
		return ErrUnhealthy
	}
	if err := t.beat(id, seq, at); err != nil {
		return err
	}
	t.serverTime, t.mode = c.Receipt.ServerTime, c.Mode
	return nil
}

// CancelFence is only for an explicit refusal from the old child. If it
// disappears after the release command, the durable intent stays in force.
func (s *StateStore) CancelFence(st *State) error {
	if !s.current(st) || st.Target.Role != "agent" || st.Journal.Phase != Draining || st.Journal.Agent == nil {
		return ErrRecovery
	}
	st.Journal.Agent = nil
	return s.save(st)
}
