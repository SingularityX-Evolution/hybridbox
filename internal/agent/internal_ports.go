package agent

import (
	"errors"
	"fmt"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type sandboxInternalPorts struct {
	bootID     string
	rebuilding int
	storage    map[string]map[int]struct{}
	egress     map[int]struct{}
	snapshot   map[int]struct{} // immutable union published atomically after rebuild
}

func (e *sandboxInternalPorts) rebuildSnapshotLocked() {
	total := len(e.egress)
	for _, set := range e.storage {
		total += len(set)
	}
	if total == 0 {
		e.snapshot = nil
		return
	}
	snap := make(map[int]struct{}, total)
	for p := range e.egress {
		snap[p] = struct{}{}
	}
	for _, set := range e.storage {
		for p := range set {
			snap[p] = struct{}{}
		}
	}
	e.snapshot = snap
}

func (a *agent) bumpInternalPortEpochLocked(sandboxID string) uint64 {
	if a.internalPortEpochs == nil {
		a.internalPortEpochs = map[string]uint64{}
	}
	a.internalPortEpochs[sandboxID]++
	return a.internalPortEpochs[sandboxID]
}

func (a *agent) bumpInternalPortEpoch(sandboxID string) {
	if sandboxID == "" {
		return
	}
	a.internalPortsMu.Lock()
	a.bumpInternalPortEpochLocked(sandboxID)
	a.internalPortsMu.Unlock()
}

func (a *agent) ensureInternalPortsEntryLocked(sandboxID, bootID string) *sandboxInternalPorts {
	if a.internalPorts == nil {
		a.internalPorts = map[string]*sandboxInternalPorts{}
	}
	entry := a.internalPorts[sandboxID]
	if entry == nil || (bootID != "" && entry.bootID != "" && entry.bootID != bootID) {
		rebuilding := 0
		if entry != nil {
			rebuilding = entry.rebuilding
		}
		entry = &sandboxInternalPorts{
			bootID:     bootID,
			rebuilding: rebuilding,
			storage:    map[string]map[int]struct{}{},
			egress:     map[int]struct{}{},
		}
		a.internalPorts[sandboxID] = entry
	}
	if bootID != "" {
		entry.bootID = bootID
	}
	return entry
}

// beginBridgeRebuild marks a sandbox's internal storage/egress bridge ports as
// transitioning so concurrent port-forward dials fail closed until the full
// post-rebuild port snapshot is published atomically.
func (a *agent) beginBridgeRebuild(sandboxID, bootID string) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	entry := a.ensureInternalPortsEntryLocked(sandboxID, bootID)
	entry.rebuilding++
	a.bumpInternalPortEpochLocked(sandboxID)
}

func (a *agent) endBridgeRebuildStorage(sandboxID, forwardKey, bootID string, mappings []guest.EndpointMapping, ok bool) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	entry := a.ensureInternalPortsEntryLocked(sandboxID, bootID)
	if !ok || len(mappings) == 0 {
		delete(entry.storage, forwardKey)
	} else {
		ports := make(map[int]struct{}, len(mappings))
		for _, m := range mappings {
			if m.ReversePort >= 1 && m.ReversePort <= 65535 {
				ports[m.ReversePort] = struct{}{}
			}
		}
		entry.storage[forwardKey] = ports
	}
	entry.rebuildSnapshotLocked()
	if entry.rebuilding > 0 {
		entry.rebuilding--
	}
	a.bumpInternalPortEpochLocked(sandboxID)
	if entry.rebuilding == 0 && len(entry.storage) == 0 && len(entry.egress) == 0 {
		delete(a.internalPorts, sandboxID)
	}
}

func (a *agent) endBridgeRebuildEgress(sandboxID, bootID string, ports []int, ok bool) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	entry := a.ensureInternalPortsEntryLocked(sandboxID, bootID)
	if !ok || len(ports) == 0 {
		entry.egress = map[int]struct{}{}
	} else {
		set := make(map[int]struct{}, len(ports))
		for _, p := range ports {
			if p >= 1 && p <= 65535 {
				set[p] = struct{}{}
			}
		}
		entry.egress = set
	}
	entry.rebuildSnapshotLocked()
	if entry.rebuilding > 0 {
		entry.rebuilding--
	}
	a.bumpInternalPortEpochLocked(sandboxID)
	if entry.rebuilding == 0 && len(entry.storage) == 0 && len(entry.egress) == 0 {
		delete(a.internalPorts, sandboxID)
	}
}

func (a *agent) setStorageInternalPorts(sandboxID, forwardKey, bootID string, mappings []guest.EndpointMapping) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	entry := a.ensureInternalPortsEntryLocked(sandboxID, bootID)
	if len(mappings) == 0 {
		delete(entry.storage, forwardKey)
	} else {
		ports := make(map[int]struct{}, len(mappings))
		for _, m := range mappings {
			if m.ReversePort >= 1 && m.ReversePort <= 65535 {
				ports[m.ReversePort] = struct{}{}
			}
		}
		entry.storage[forwardKey] = ports
	}
	entry.rebuildSnapshotLocked()
	a.bumpInternalPortEpochLocked(sandboxID)
	if entry.rebuilding == 0 && len(entry.storage) == 0 && len(entry.egress) == 0 {
		delete(a.internalPorts, sandboxID)
	}
}

func (a *agent) setEgressInternalPorts(sandboxID, bootID string, ports []int) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	if len(ports) == 0 {
		if entry := a.internalPorts[sandboxID]; entry != nil {
			entry.egress = map[int]struct{}{}
			entry.rebuildSnapshotLocked()
			a.bumpInternalPortEpochLocked(sandboxID)
			if entry.rebuilding == 0 && len(entry.storage) == 0 {
				delete(a.internalPorts, sandboxID)
			}
		}
		return
	}
	entry := a.ensureInternalPortsEntryLocked(sandboxID, bootID)
	set := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = struct{}{}
		}
	}
	entry.egress = set
	entry.rebuildSnapshotLocked()
	a.bumpInternalPortEpochLocked(sandboxID)
}

func (a *agent) clearInternalPorts(sandboxID string) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	if sandboxID == "" {
		for id := range a.internalPorts {
			a.bumpInternalPortEpochLocked(id)
		}
		clear(a.internalPorts)
		return
	}
	if entry := a.internalPorts[sandboxID]; entry != nil {
		entry.storage = map[string]map[int]struct{}{}
		entry.egress = map[int]struct{}{}
		entry.snapshot = nil
		a.bumpInternalPortEpochLocked(sandboxID)
		if entry.rebuilding == 0 {
			delete(a.internalPorts, sandboxID)
		}
	}
}

func (a *agent) beginGuestPortDial(sandboxID, bootID string, port int) (uint64, error) {
	a.internalPortsMu.RLock()
	defer a.internalPortsMu.RUnlock()
	epoch := a.internalPortEpochs[sandboxID]
	entry := a.internalPorts[sandboxID]
	if entry == nil {
		return epoch, nil
	}
	if entry.rebuilding > 0 {
		return 0, fmt.Errorf("%w: sandbox internal bridge rebuild in progress", transport.ErrPortForwardTemporaryUnavailable)
	}
	if bootID != "" && entry.bootID != "" && entry.bootID != bootID {
		return 0, errors.New("sandbox internal bridge boot identity mismatch")
	}
	if _, blocked := entry.snapshot[port]; blocked {
		return 0, errors.New("target port is reserved and cannot be forwarded")
	}
	return epoch, nil
}

func (a *agent) verifyGuestPortDial(sandboxID, bootID string, port int, startEpoch uint64) error {
	a.internalPortsMu.RLock()
	defer a.internalPortsMu.RUnlock()
	if a.internalPortEpochs[sandboxID] != startEpoch {
		return errors.New("sandbox internal bridge ports changed during dial")
	}
	entry := a.internalPorts[sandboxID]
	if entry == nil {
		return nil
	}
	if entry.rebuilding > 0 {
		return fmt.Errorf("%w: sandbox internal bridge rebuild in progress", transport.ErrPortForwardTemporaryUnavailable)
	}
	if bootID != "" && entry.bootID != "" && entry.bootID != bootID {
		return errors.New("sandbox internal bridge boot identity mismatch")
	}
	if _, blocked := entry.snapshot[port]; blocked {
		return errors.New("target port is reserved and cannot be forwarded")
	}
	return nil
}

func (a *agent) isInternalGuestPort(sandboxID, bootID string, port int) bool {
	_, err := a.beginGuestPortDial(sandboxID, bootID, port)
	return err != nil
}

func (a *agent) filterInternalPorts(sandboxID, bootID string, ports []protocol.ListeningPort) []protocol.ListeningPort {
	if len(ports) == 0 {
		return nil
	}
	a.internalPortsMu.RLock()
	entry := a.internalPorts[sandboxID]
	if entry != nil && bootID != "" && entry.bootID != "" && entry.bootID != bootID {
		a.internalPortsMu.RUnlock()
		return nil
	}
	var snap map[int]struct{}
	if entry != nil {
		snap = entry.snapshot
	}
	a.internalPortsMu.RUnlock()
	if len(snap) == 0 {
		return ports
	}
	out := make([]protocol.ListeningPort, 0, len(ports))
	for _, p := range ports {
		if _, blocked := snap[p.Port]; !blocked {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
