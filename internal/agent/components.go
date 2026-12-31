package agent

import (
	"context"
	"errors"
	"runtime"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Capsule guests must verify the controller's binding in the same ready RPC.
// Older helpers reject the unknown field rather than starting workloads.
func readyWithCapsule(ctx context.Context, ssh guestAPI, state *protocol.RuntimeState, c *protocol.CapsuleBinding) (string, error) {
	if c == nil {
		return guestReady(ctx, ssh, state)
	}
	reply, err := ssh.Call(ctx, guest.Request{Action: "ready", Capsule: c})
	if err != nil {
		return "", err
	}
	if reply.Error != "" || reply.BootID == "" {
		return "", errors.New("capsule guest readiness failed")
	}
	if reply.Build.Normalize() {
		state.HelperBuild = &reply.Build
	}
	return reply.BootID, nil
}

// Consume the existing pinned SSH ready response. No extra guest round trip.
func guestReady(ctx context.Context, ssh guestAPI, state *protocol.RuntimeState) (string, error) {
	if current, ok := ssh.(interface {
		ReadyInfo(context.Context) (guest.Reply, error)
	}); ok {
		reply, err := current.ReadyInfo(ctx)
		if err == nil && reply.Build.Normalize() {
			state.HelperBuild = &reply.Build
		}
		return reply.BootID, err
	}
	return ssh.Ready(ctx)
}

func (a *agent) componentSnapshot() component.Status {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.desired.SupportsComponentStatusV1 || a.refreshed.IsZero() || time.Since(a.refreshed) > policyTTL || a.desired.LeaseEpoch != a.lease.Epoch {
		return component.Status{}
	}
	v := component.Status{Build: a.cfg.Build, Role: "agent", NodeID: a.cfg.Client.NodeID, OS: runtime.GOOS, Arch: runtime.GOARCH,
		InstanceID: a.instanceID, LeaseEpoch: a.lease.Epoch, EffectiveMode: a.cfg.UpdateMode, UpdatePhase: "observing", ObservedAt: time.Now().UTC()}
	a.updateActivity(&v)
	for _, b := range a.desired.Sandboxes {
		local := a.local[b.ID]
		st := local.State
		if b.AccessRevoked || b.Observed != "running" || b.Generation != local.Generation || st.State != "running" || st.BootID == "" || b.BootID != st.BootID {
			continue
		}
		g := component.Guest{SandboxID: b.ID, Generation: b.Generation, BootID: st.BootID, Expected: st.ExpectedHelperSHA256, Measured: st.MeasuredHelperSHA256}
		if st.HelperBuild != nil {
			g.Build = *st.HelperBuild
		}
		g.Version = component.Version(g.Version)
		v.GuestHelpers = append(v.GuestHelpers, g)
	}
	return v
}

func (a *agent) sendComponents(ctx context.Context, c *client.Client) error {
	digest := a.digest()
	v := a.componentSnapshot()
	if v.Role == "" {
		return nil
	}
	v.ArtifactSHA256 = digest
	if err := c.Do(ctx, "POST", "/v1/component-status", v, nil, ""); err != nil {
		return err
	}
	if rt, ok := a.runtimes[nativeRuntime()].(interface{ HelperStatus() *component.Status }); ok {
		if probe := rt.HelperStatus(); probe != nil {
			helper := *probe
			helper.NodeID, helper.InstanceID, helper.LeaseEpoch, helper.ObservedAt = v.NodeID, v.InstanceID, v.LeaseEpoch, v.ObservedAt
			return c.Do(ctx, "POST", "/v1/component-status", helper, nil, "")
		}
	}
	return nil
}
