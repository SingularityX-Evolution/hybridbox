package control

import (
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func sizingCapability(n protocol.Node, b protocol.Sandbox) *protocol.Capability {
	for i := range n.Capabilities {
		c := &n.Capabilities[i]
		if c.Runtime == b.Runtime && c.Arch == b.Environment.Arch && c.Available &&
			c.NetworkIsolation && c.ResourceSizing && c.Topology != nil && c.ResourceLimits != nil {
			return c
		}
	}
	return nil
}

func (s *Server) checkSizing(n protocol.Node, b protocol.Sandbox, boxes []protocol.Sandbox) error {
	c := sizingCapability(n, b)
	if c == nil {
		return fail(409, "resource_sizing_unavailable", "target node must report resource sizing support (update the Agent and, on Linux, the Host Helper)")
	}
	status := n.Status
	if status == nil || status.Arch != c.Arch || s.now().Sub(status.CheckedAt) > nodeLeaseTTL ||
		status.CheckedAt.After(s.now().Add(time.Second)) ||
		(status.Phase != "ready" && !(n.OwnerKind != "project" && status.Phase == "notready" && status.Reason == "node recipes are locally managed")) {
		return fail(409, "capacity_unavailable", "target node has no current capacity measurement")
	}
	r := b.Resources
	t := c.Topology
	cpu := min(t.AllocatableVCPU, status.Limits.MaxVCPU, c.ResourceLimits.MaxVCPU, status.Capacity.TotalVCPU)
	memory := min(t.AllocatableMemoryMiB, status.Limits.MaxMemoryMiB, c.ResourceLimits.MaxMemoryMiB, status.Capacity.TotalMemoryMiB)
	count := min(status.Limits.MaxVMs, c.ResourceLimits.MaxVMs)
	if n.Limits != nil {
		cpu, memory, count = min(cpu, n.Limits.MaxVCPU), min(memory, n.Limits.MaxMemoryMiB), min(count, n.Limits.MaxVMs)
	}
	if cpu < 1 || memory < 256 || count < 1 {
		return fail(409, "capacity_unavailable", "target node CPU, RAM or VM budget is unavailable")
	}
	if r.VCPU > cpu || r.MemoryMiB > memory || !t.VMLimits.Allows(r) ||
		!status.Limits.VMLimits.Allows(r) || !c.ResourceLimits.VMLimits.Allows(r) ||
		(n.Limits != nil && !n.Limits.VMLimits.Allows(r)) {
		return fail(409, "node_capacity", "CPU or RAM exceeds the target node's per-VM or total limits")
	}

	// Include command reservations even before the node has sampled them.
	// A temporarily double-counted transition is safer than over-admission.
	ops, err := list[protocol.Operation](s.store.db, "operation")
	if err != nil {
		return err
	}
	reserved := make(map[string]bool)
	for _, op := range ops {
		if op.NodeID == n.ID && (op.Action == "create" || op.Action == "start") &&
			(op.State == "pending" || op.State == "running" || op.State == "unknown") {
			reserved[op.SandboxID] = true
		}
	}
	liveCPU, liveMemory, liveCount := int64(0), int64(0), int64(0)
	pendingCPU, pendingMemory, pendingCount := int64(0), int64(0), int64(0)
	for _, other := range boxes {
		if other.NodeID != n.ID || other.ID == b.ID {
			continue
		}
		otherCPU, otherMemory := int64(min(other.Resources.VCPU, cpu+1)), int64(min(other.Resources.MemoryMiB, memory+1))
		switch {
		case other.Observed == "running":
			liveCPU += otherCPU
			liveMemory += otherMemory
			liveCount++
		case reserved[other.ID] || other.Observed == "stopping" || other.Observed == "unknown":
			pendingCPU += otherCPU
			pendingMemory += otherMemory
			pendingCount++
		}
	}
	capacity := status.Capacity
	if capacity.AllocatedVCPU > cpu || capacity.ReservedVCPU > cpu ||
		capacity.AllocatedMemoryMiB > memory || capacity.ReservedMemoryMiB > memory ||
		capacity.RunningVMs > count || capacity.ReservedVMs > count {
		return fail(409, "node_capacity", "target node reports allocations above its resource budget")
	}
	if int64(r.VCPU)+max(int64(capacity.AllocatedVCPU), liveCPU)+max(int64(capacity.ReservedVCPU), pendingCPU) > int64(cpu) ||
		int64(r.MemoryMiB)+max(int64(capacity.AllocatedMemoryMiB), liveMemory)+max(int64(capacity.ReservedMemoryMiB), pendingMemory) > int64(memory) ||
		1+max(int64(capacity.RunningVMs), liveCount)+max(int64(capacity.ReservedVMs), pendingCount) > int64(count) {
		return fail(409, "node_capacity", "target node lacks free CPU, RAM or VM slots for this specification")
	}
	return nil
}

func (s *Server) queueResize(w http.ResponseWriter, a actor, b protocol.Sandbox, target protocol.VMSizing, scope, key, digest string) error {
	if b.AccessRevoked {
		return fail(403, "access_revoked", "sandbox access is revoked")
	}
	if b.Desired != "stopped" || b.Observed != "stopped" {
		return fail(409, "invalid_state", "resize requires a confirmed stopped sandbox")
	}
	if err := target.Validate(b.Runtime); err != nil {
		return fail(400, "invalid_resources", err.Error())
	}
	n, err := get[protocol.Node](s.store.db, "node", b.NodeID)
	if err != nil {
		return databaseUnavailable()
	}
	if !s.inProject(a, n.Project) {
		return fail(404, "not_found", "node not found")
	}
	if err := s.nodeEligible(n); err != nil {
		return err
	}
	if err := s.nodeAdmissionReady(n); err != nil {
		return err
	}
	boxes, err := list[protocol.Sandbox](s.store.db, "sandbox")
	if err != nil {
		return err
	}
	request := b
	request.Resources = target.Apply(b.Resources)
	if err := s.checkSizing(n, request, boxes); err != nil {
		return err
	}
	b.Revision++
	b.UpdatedAt = s.now()
	op := protocol.Operation{ID: protocol.NewID("op"), IdempotencyKey: key, Actor: a.subject, Project: b.Project, OrgID: b.OrgID,
		NodeID: b.NodeID, SandboxID: b.ID, Action: "resize", Resize: &target, ExpectedRevision: b.Revision,
		State: "pending", CreatedAt: s.now(), UpdatedAt: s.now()}
	if err := s.saveOperation(a, scope, key, digest, b, op); err != nil {
		return err
	}
	operationResponse(w, op)
	return nil
}
