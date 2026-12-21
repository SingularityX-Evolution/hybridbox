package control

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func runtimeTopology(n protocol.Node, c protocol.Capability) *protocol.NodeCapabilities {
	if n.Status != nil && n.Status.NodeCapabilities != nil && n.Status.Arch == c.Arch &&
		((n.Status.Platform == "darwin" && c.Runtime == "mac-vz") ||
			(n.Status.Platform == "linux" && (c.Runtime == "linux-firecracker"))) {
		return n.Status.NodeCapabilities
	}
	return c.Topology
}

func (s *Server) checkSandboxFeatures(n protocol.Node, b protocol.Sandbox) error {
	if b.WorkloadIdentity != nil {
		if err := b.WorkloadIdentity.Validate(); err != nil {
			return fail(400, "invalid_request", err.Error())
		}
	}
	if b.Resources.GPU != nil {
		request := b.Resources.GPU
		if err := request.Validate(); err != nil {
			return fail(400, "invalid_gpu_request", err.Error())
		}
		var gpu *protocol.NodeCapabilities
		for _, c := range n.Capabilities {
			if c.Runtime == "linux-gpu" && c.Arch == b.Environment.Arch && c.Available && b.Runtime == c.Runtime {
				gpu = runtimeTopology(n, c)
				if gpu == nil {
					return fail(409, "insufficient_gpu_capacity", "GPU runtime reports no device inventory")
				}
				break
			}
		}
		if gpu == nil {
			return fail(409, "gpu_runtime_unavailable", "requested GPU requires an available linux-gpu runtime on the target node")
		}
		count := 0
		for _, device := range gpu.GPUDevices {
			if (request.Model == "" || strings.EqualFold(request.Model, device.Model)) && request.MinVRAMMiB <= device.FreeVRAMMiB &&
				slices.Contains(device.IsolationModes, request.Isolation) {
				count++
			}
		}
		if count < request.Count {
			return fail(409, "insufficient_gpu_capacity", "target node cannot satisfy the requested GPU devices")
		}
	} else if b.Runtime == "linux-gpu" {
		return fail(409, "gpu_runtime_unavailable", "linux-gpu requires an explicit GPU resource request")
	}
	p := b.NetworkPolicy
	if p != nil {
		if err := p.Validate(); err != nil {
			return fail(400, "invalid_network_policy", err.Error())
		}
		if b.TrustedLab {
			return fail(400, "invalid_network_policy", "network policy requires isolated compute")
		}
		if b.Runtime == "linux-firecracker" {
			for _, endpoint := range p.L4Allowlist {
				if !netip.MustParseAddr(endpoint.Address).Is4() {
					return fail(400, "invalid_network_policy", "Firecracker L4 egress requires IPv4 endpoints")
				}
			}
		}
	}
	for _, c := range n.Capabilities {
		if c.Runtime != b.Runtime || c.Arch != b.Environment.Arch || !c.Available {
			continue
		}
		t := runtimeTopology(n, c)
		if t != nil && !t.VMLimits.Allows(b.Resources) {
			return fail(409, "node_capacity", "request exceeds target node per-VM limits")
		}
		if p == nil {
			return nil
		}
		if !c.NetworkIsolation || t == nil ||
			((p.AllowPublicInternet || len(p.L4Allowlist) != 0) && !t.L4AllowlistSupported) ||
			((p.PreferVsock || len(p.VsockForwards) != 0) && !t.VsockSupported) {
			return fail(409, "network_policy_unavailable", "target runtime cannot enforce the requested network policy")
		}
		for _, f := range p.VsockForwards {
			if !slices.Contains(t.VsockEndpointKeys, f.HostEndpointKey) {
				return fail(409, "vsock_endpoint_unapproved", "target node has not approved the requested vsock endpoint key")
			}
			if b.Runtime == "mac-vz" && f.GuestPort == protocol.GuestEgressProxyPort {
				return fail(400, "invalid_network_policy", "guest port is reserved for the managed egress proxy")
			}
		}
		return nil
	}
	return nil // The existing runtime/architecture validation supplies the error.
}

func validateTopology(t *protocol.NodeCapabilities) error {
	if t == nil {
		return nil
	}
	if err := t.VMLimits.Validate(); err != nil {
		return fail(400, "invalid_status", err.Error())
	}
	if t.TotalVCPU < 1 || t.TotalMemoryMiB < 256 || t.NUMANodes < 1 ||
		t.AllocatableVCPU < 0 || t.AllocatableVCPU > t.TotalVCPU ||
		t.AllocatableMemoryMiB < 0 || t.AllocatableMemoryMiB > t.TotalMemoryMiB ||
		t.MaxVCPUPerVM > t.AllocatableVCPU || t.MaxMemoryMiBPerVM > t.AllocatableMemoryMiB ||
		len(t.GPUDevices) > 64 || len(t.VsockEndpointKeys) > 64 {
		return fail(400, "invalid_status", "invalid node topology")
	}
	keys := map[string]bool{}
	for _, key := range t.VsockEndpointKeys {
		if !protocol.ValidID(key) || keys[key] {
			return fail(400, "invalid_status", "invalid vsock endpoint registry")
		}
		keys[key] = true
	}
	devices, indexes := map[string]bool{}, map[int]bool{}
	for _, g := range t.GPUDevices {
		if g.Index < 0 || indexes[g.Index] || devices[g.UUID] || g.UUID == "" || g.Vendor == "" || g.Model == "" ||
			!cleanLabel(g.UUID, 128) || !cleanLabel(g.Vendor, 128) || !cleanLabel(g.Model, 128) || !cleanLabel(g.DriverVersion, 128) ||
			g.TotalVRAMMiB <= 0 || g.FreeVRAMMiB < 0 || g.FreeVRAMMiB > g.TotalVRAMMiB ||
			len(g.IsolationModes) > 3 {
			return fail(400, "invalid_status", "invalid GPU inventory")
		}
		for _, mode := range g.IsolationModes {
			if !protocol.ValidGPUIsolation(mode) {
				return fail(400, "invalid_status", "invalid GPU isolation mode")
			}
		}
		devices[g.UUID], indexes[g.Index] = true, true
	}
	return nil
}
