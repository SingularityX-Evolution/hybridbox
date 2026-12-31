package agent

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type hostStorageRuntime interface {
	CheckHostStorage(context.Context, protocol.Sandbox) (bool, error)
}

func hostProfiles(profiles []protocol.StorageProfile) bool {
	for _, p := range profiles {
		if hoststorage.IsProfile(p) {
			return true
		}
	}
	return false
}
func (a *agent) ownsHostStorage(ctx context.Context, b protocol.Sandbox) bool {
	if saved, ok := a.journal.Sandboxes[b.ID]; ok && hostProfiles(saved.Profiles) {
		return true
	}
	if rt, ok := a.runtimes[b.Runtime].(hostStorageRuntime); ok {
		owned, _ := rt.CheckHostStorage(ctx, b)
		return owned
	}
	return false
}

// An unmount alone cannot revoke a virtiofs device from a guest with root. Stop
// the owned VM so the host share disappears, including on stale control policy.
func (a *agent) stopHostStorage(parent context.Context, b protocol.Sandbox, reasons ...string) (protocol.RuntimeState, error) {
	reason := "HostStorageCleanup"
	if len(reasons) > 0 {
		reason = reasons[0]
	}
	// Emit only fixed reason codes and IDs, never guest output, source paths,
	// profile content or credentials. Automatic cleanup has no control operation.
	log.Printf("host_storage_stop sandbox=%s reason=%q", b.ID, reason)
	a.closeForwards(b.ID)
	rt := a.runtimes[b.Runtime]
	if rt == nil {
		return protocol.RuntimeState{ID: b.ID, State: "unknown"}, errors.New("host storage runtime unavailable")
	}
	// Cleanup must still run after a canceled command or failed guest readiness.
	// Do not inspect first: guest SSH can consume the whole shutdown deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 15*time.Second)
	defer cancel()
	_, stopErr := rt.Stop(ctx, b.ID, true)
	state, e := rt.Inspect(ctx, b.ID)
	state.Ready = false
	if e == nil && (state.State == "stopped" || state.State == "absent" || state.State == "deleted") {
		log.Printf("host_storage_stopped sandbox=%s reason=%q state=%s", b.ID, reason, state.State)
		return state, nil
	}
	log.Printf("host_storage_cleanup_incomplete sandbox=%s reason=%q state=%s", b.ID, reason, state.State)
	if stopErr != nil {
		return state, stopErr
	}
	if e == nil && state.State != "stopped" && state.State != "absent" && state.State != "deleted" {
		e = errors.New("host storage shutdown not confirmed")
	}
	return state, e
}

func (a *agent) readyHostStorage(ctx context.Context, b protocol.Sandbox, state protocol.RuntimeState, profiles []protocol.StorageProfile) (protocol.RuntimeState, error) {
	fail := func(reason string, cause error) (protocol.RuntimeState, error) {
		st, e := a.stopHostStorage(ctx, b, reason)
		if e != nil {
			st.Ready = false
			st.Reason = "HostStorageCleanupIncomplete"
			return st, e
		}
		st.Reason = "HostStorageUnavailable"
		return st, cause
	}
	if e := hoststorage.ValidateSandbox(a.cfg.HostStorageFile, b, profiles); e != nil {
		return fail("HostStoragePolicyRejected", e)
	}
	check, ok := a.runtimes[b.Runtime].(hostStorageRuntime)
	if !ok {
		return fail("HostStorageRuntimeUnsupported", errors.New("runtime lacks approved host storage"))
	}
	owned, e := check.CheckHostStorage(ctx, b)
	if e != nil {
		return fail("HostStorageRecipeRejected", e)
	}
	if !owned || b.AccessRevoked || state.State != "running" || !state.Ready {
		return fail("HostStorageRuntimeNotReady:"+state.Reason, errors.New("host filesystem or guest mount is not ready"))
	}
	ep, e := a.runtimes[b.Runtime].Endpoint(ctx, b.ID)
	if e != nil {
		return fail("HostStorageEndpointUnavailable", e)
	}
	ssh := a.guest(ep)
	boot, e := readyWithCapsule(ctx, ssh, &state, b.Capsule)
	if e != nil {
		reason := "HostStorageGuestHelperUnavailable"
		if ctx.Err() != nil {
			reason = "HostStorageGuestHelperContextExpired"
		}
		return fail(reason, e)
	}
	if state.BootID != "" && state.BootID != boot {
		return fail("HostStorageGuestBootChanged", errors.New("host-share guest boot identity changed"))
	}
	state.BootID = boot
	a.invalidateStaleLocalBoot(b.ID, boot)
	// Only expose the gateway after the workload identity is ready on this boot.
	if e = a.prepareCredential(ctx, b, boot, ssh); e != nil {
		a.closeForwards(b.ID)
		state.Ready = false
		return state, e
	}
	if e = a.ensureEgress(ctx, b, ep, boot); e != nil {
		return fail("HostStorageEgressUnavailable", e)
	}
	state.Ready = true
	return state, nil
}
