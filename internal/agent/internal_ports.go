package agent

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type sandboxInternalPorts struct {
	bootID  string
	storage map[string]map[int]struct{}
	egress  map[int]struct{}
}

func (a *agent) setStorageInternalPorts(sandboxID, forwardKey, bootID string, mappings []guest.EndpointMapping) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	if a.internalPorts == nil {
		a.internalPorts = map[string]*sandboxInternalPorts{}
	}
	entry := a.internalPorts[sandboxID]
	if entry == nil || (bootID != "" && entry.bootID != "" && entry.bootID != bootID) {
		entry = &sandboxInternalPorts{bootID: bootID, storage: map[string]map[int]struct{}{}, egress: map[int]struct{}{}}
		a.internalPorts[sandboxID] = entry
	}
	if bootID != "" {
		entry.bootID = bootID
	}
	if len(mappings) == 0 {
		delete(entry.storage, forwardKey)
		return
	}
	ports := make(map[int]struct{}, len(mappings))
	for _, m := range mappings {
		if m.ReversePort >= 1 && m.ReversePort <= 65535 {
			ports[m.ReversePort] = struct{}{}
		}
	}
	entry.storage[forwardKey] = ports
}

func (a *agent) setEgressInternalPorts(sandboxID, bootID string, ports []int) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	if a.internalPorts == nil {
		a.internalPorts = map[string]*sandboxInternalPorts{}
	}
	if len(ports) == 0 {
		if entry := a.internalPorts[sandboxID]; entry != nil {
			entry.egress = map[int]struct{}{}
			if len(entry.storage) == 0 {
				delete(a.internalPorts, sandboxID)
			}
		}
		return
	}
	entry := a.internalPorts[sandboxID]
	if entry == nil || (bootID != "" && entry.bootID != "" && entry.bootID != bootID) {
		entry = &sandboxInternalPorts{bootID: bootID, storage: map[string]map[int]struct{}{}, egress: map[int]struct{}{}}
		a.internalPorts[sandboxID] = entry
	}
	if bootID != "" {
		entry.bootID = bootID
	}
	set := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = struct{}{}
		}
	}
	entry.egress = set
}

func (a *agent) clearInternalPorts(sandboxID string) {
	a.internalPortsMu.Lock()
	defer a.internalPortsMu.Unlock()
	if sandboxID == "" {
		clear(a.internalPorts)
		return
	}
	delete(a.internalPorts, sandboxID)
}

func (a *agent) isInternalGuestPort(sandboxID, bootID string, port int) bool {
	a.internalPortsMu.RLock()
	defer a.internalPortsMu.RUnlock()
	entry := a.internalPorts[sandboxID]
	if entry == nil {
		return false
	}
	if bootID != "" && entry.bootID != "" && entry.bootID != bootID {
		return false
	}
	if _, ok := entry.egress[port]; ok {
		return true
	}
	for _, set := range entry.storage {
		if _, ok := set[port]; ok {
			return true
		}
	}
	return false
}

func (a *agent) filterInternalPorts(sandboxID, bootID string, ports []protocol.ListeningPort) []protocol.ListeningPort {
	if len(ports) == 0 {
		return nil
	}
	a.internalPortsMu.RLock()
	entry := a.internalPorts[sandboxID]
	if entry == nil || (bootID != "" && entry.bootID != "" && entry.bootID != bootID) {
		a.internalPortsMu.RUnlock()
		return ports
	}
	out := make([]protocol.ListeningPort, 0, len(ports))
	for _, p := range ports {
		blocked := false
		if _, ok := entry.egress[p.Port]; ok {
			blocked = true
		}
		if !blocked {
			for _, set := range entry.storage {
				if _, ok := set[p.Port]; ok {
					blocked = true
					break
				}
			}
		}
		if !blocked {
			out = append(out, p)
		}
	}
	a.internalPortsMu.RUnlock()
	if len(out) == 0 {
		return nil
	}
	return out
}
