package transport

import (
	"context"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// Resolve the actual magicsock self relay, never the configured peer
// region. Missing or ambiguous runtime evidence is reported as zero.
func (n *nodeTransport) observedHome(st *ipnstate.Status) int {
	if st == nil || st.Self == nil || st.Self.Relay == "" {
		return 0
	}
	n.update.Lock()
	defer n.update.Unlock()
	home := 0
	for id, r := range n.regions {
		if r.RegionCode == st.Self.Relay {
			if home != 0 {
				return 0
			}
			home = int(id)
		}
	}
	return home
}
func (o *PathObserver) home(id int) protocol.TransportPathStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id > 0 {
		if o.lastHome > 0 && o.lastHome != id {
			o.status.HomeDERPChanges++
		}
		o.lastHome = id
	}
	o.status.HomeDERP = max(0, id)
	return o.sanitizeLocked(o.status)
}

func (o *PathObserver) observeLocked(st protocol.TransportPathStatus) protocol.TransportPathStatus {
	st = o.sanitizeLocked(st)
	st.PathSwitches = o.status.PathSwitches
	st.HomeDERPChanges = o.status.HomeDERPChanges
	if st.Kind != protocol.TransportPathUnknown {
		if o.lastPath != "" && o.lastPath != st.Kind {
			st.PathSwitches++
		}
		o.lastPath = st.Kind
	}
	return st
}

func recordPath(ctx context.Context, s protocol.TransportPathStatus) {
	if !diag.Enabled() {
		return
	}
	diag.Record(ctx, "home_derp", time.Time{}, nil, int64(s.HomeDERP))
	diag.Record(ctx, "home_drift", time.Time{}, nil, int64(s.HomeDERPChanges))
	diag.Record(ctx, string(s.Kind), time.Time{}, nil, int64(s.DERPRegionID))
	diag.Record(ctx, "path_switch", time.Time{}, nil, int64(s.PathSwitches))
}

// A signed probe must never inherit a different active peer's direct path.
func (s *Server) probePath(peer string) protocol.TransportPathStatus {
	unknown := protocol.TransportPathStatus{Kind: protocol.TransportPathUnknown, ObservedAt: time.Now().UTC()}
	var k key.NodePublic
	if k.UnmarshalText([]byte(peer)) != nil {
		return unknown
	}
	s.tailMu.RLock()
	defer s.tailMu.RUnlock()
	n := s.tail
	if n == nil || s.tailClosed {
		return unknown
	}
	n.mu.Lock()
	p := n.peers[nodeIP(k)]
	if p == nil || p.node.Key() != k {
		n.mu.Unlock()
		return unknown
	}
	if p.observation == nil {
		p.observation = NewPathObserver(RegionSTUNEnabled(s.effectiveRegion), RegionIDOf(s.effectiveRegion))
	}
	obs := p.observation
	n.mu.Unlock()
	st := n.Status()
	obs.ObserveIPNStatus(&ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{k: st.Peer[k]}})
	return obs.home(n.observedHome(st))
}
