package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type hostRuntime struct {
	*fakeRuntime
	checkError        error
	stopContextErr    error
	inspectBeforeStop bool
}

func (f *hostRuntime) CheckHostStorage(context.Context, protocol.Sandbox) (bool, error) {
	return true, f.checkError
}
func (f *hostRuntime) Stop(ctx context.Context, id string, force bool) (protocol.RuntimeState, error) {
	f.stopContextErr = ctx.Err()
	return f.fakeRuntime.Stop(ctx, id, force)
}
func (f *hostRuntime) Inspect(ctx context.Context, id string) (protocol.RuntimeState, error) {
	if f.stops == 0 {
		f.inspectBeforeStop = true
	}
	return f.fakeRuntime.Inspect(ctx, id)
}

func TestHostShutdownSurvivesCanceledOperationAndAvoidsGuestPreflight(t *testing.T) {
	a, rt, _, c := fixture(t)
	h := &hostRuntime{fakeRuntime: rt}
	a.runtimes["mac-vz"] = h
	rt.state = protocol.RuntimeState{State: "running", Ready: true}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st, err := a.stopHostStorage(ctx, c.Sandbox)
	if err != nil || st.State != "stopped" || st.Ready || rt.stops != 1 || !rt.forced || h.stopContextErr != nil || h.inspectBeforeStop {
		t.Fatalf("unsafe host cleanup: state=%+v err=%v stops=%d canceled=%v preflight=%v", st, err, rt.stops, h.stopContextErr, h.inspectBeforeStop)
	}
}

func TestRemovedPublicHostRecipeCannotBecomeLegacyReady(t *testing.T) {
	a, rt, _, c := fixture(t)
	a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt, checkError: errors.New("host recipe removed")}
	rt.state = protocol.RuntimeState{State: "running", Ready: true, BootID: "boot-one"}
	st, err := a.ready(context.Background(), c.Sandbox, rt.state, nil)
	if err == nil || st.State != "stopped" || st.Ready || rt.stops != 1 {
		t.Fatalf("host removal did not stop: %+v %v", st, err)
	}
}

func TestStaleControlAndMissingJournalStopOwnedHostVM(t *testing.T) {
	for _, scenario := range []string{"stale-control", "missing-journal", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			a, rt, _, c := fixture(t)
			a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt}
			rt.state = protocol.RuntimeState{State: "running", Ready: true, BootID: "boot-one"}
			a.desired.Commands = nil
			switch scenario {
			case "stale-control":
				a.refreshed = time.Time{}
				a.journal.Sandboxes[c.Sandbox.ID] = savedSandbox{Sandbox: c.Sandbox}
			case "revoked":
				a.desired.Sandboxes[0].AccessRevoked = true
			}
			if err := a.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if rt.stops != 1 || rt.state.State != "stopped" {
				t.Fatalf("%s did not revoke host device: %+v", scenario, rt.state)
			}
		})
	}
}

func TestHostInspectionFailureStillAttemptsHostSideShutdown(t *testing.T) {
	a, rt, _, c := fixture(t)
	a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt}
	rt.state = protocol.RuntimeState{State: "running", Ready: true}
	rt.inspectError = errors.New("guest or Lima inspection unavailable")
	a.desired.Commands = nil
	if err := a.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rt.stops != 1 || !rt.forced {
		t.Fatal("inspection failure prevented host device revocation")
	}
	if a.observations[c.Sandbox.ID].Runtime.Ready {
		t.Fatal("failed inspection left access ready")
	}
}

func TestHostStorageDoesNotKeepGatewayOpenWithoutWorkloadCredentials(t *testing.T) {
	a, rt, _, c := fixture(t)
	a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt}
	b := c.Sandbox
	b.WorkloadIdentity = &protocol.WorkloadIdentity{Labels: map[string]string{"job": "smoke", "version": "v1"}}
	b.NetworkPolicy = &protocol.NetworkPolicy{PreferVsock: true, VsockForwards: []protocol.VsockForward{
		{GuestPort: 7443, HostEndpointKey: "gateway"},
	}}
	a.desired.Sandboxes[0] = b
	st := protocol.RuntimeState{State: "running", Ready: true, BootID: "boot-one"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.egress = map[string]*egressSession{b.ID: {
		boot: st.BootID, generation: b.Generation, cancel: cancel, done: make(chan struct{}),
	}}
	got, err := a.ready(context.Background(), b, st, nil)
	if err == nil || got.Ready || ctx.Err() == nil || a.egress[b.ID] != nil {
		t.Fatalf("gateway retained without credential delivery: %+v %v", got, err)
	}
}
