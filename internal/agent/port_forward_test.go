package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type portListerGuest struct {
	*fakeGuest
	ports    []protocol.ListeningPort
	portsErr error
}

func (p *portListerGuest) ListPorts(context.Context) ([]protocol.ListeningPort, error) {
	return p.ports, p.portsErr
}

func TestAgentPortForwardAuthorizationAndThirdDefenseDial(t *testing.T) {
	a, _, _, c := fixture(t)
	b := c.Sandbox
	b.Observed = "running"
	b.Readiness = "ready"
	b.BootID = "boot-one"
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 4444, HostEndpointKey: "internal"}},
	}
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
	}

	base := protocol.Grant{
		ID:               "grant-pf",
		Actor:            "alice",
		Project:          b.Project,
		TargetNodeID:     b.NodeID,
		TargetSandboxID:  b.ID,
		TargetGeneration: b.Generation,
		Action:           "port-forward",
		TargetPort:       3000,
		IssuedAt:         time.Now().Add(-time.Second),
		ExpiresAt:        time.Now().Add(time.Minute),
	}
	if err := a.authorize(context.Background(), base); err != nil {
		t.Fatalf("valid port-forward denied: %v", err)
	}
	for _, port := range []int{0, 22, 53, 3128, 4444, 65536} {
		bad := base
		bad.TargetPort = port
		if err := a.authorize(context.Background(), bad); err == nil {
			t.Fatalf("blocked port %d authorized", port)
		}
		if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: port}); err == nil {
			t.Fatalf("blocked port %d passed agent dial defense", port)
		}
	}
	// Stale policy (>30s) must fail closed.
	a.refreshed = time.Now().Add(-policyTTL - time.Second)
	if err := a.authorize(context.Background(), base); err == nil {
		t.Fatal("stale policy authorized port-forward")
	}
}

func TestAgentWorkloadObservationPortDiscoveryAndGracefulFallback(t *testing.T) {
	a, _, fg, c := fixture(t)
	b := c.Sandbox
	b.Observed = "running"
	b.Readiness = "ready"
	b.BootID = "boot-one"
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 4444, HostEndpointKey: "internal"}},
	}
	state := protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}

	lg := &portListerGuest{
		fakeGuest: fg,
		ports: []protocol.ListeningPort{
			{Port: 22, Address: "0.0.0.0", Process: "sshd"},
			{Port: 3128, Address: "127.0.0.1", Process: "egress"},
			{Port: 4444, Address: "127.0.0.1", Process: "vsock"},
			{Port: 5173, Address: "::1", Process: "vite"},
			{Port: 3000, Address: "127.0.0.1", Process: "node"},
		},
	}
	a.guest = func(protocol.GuestEndpoint) guestAPI { return lg }

	w := a.workloadObservation(context.Background(), b, state, a.desired)
	if w == nil || len(w.ListeningPorts) != 2 || w.ListeningPorts[0].Port != 3000 || w.ListeningPorts[1].Port != 5173 {
		t.Fatalf("unexpected discovered ports: %+v", w)
	}

	// Simulate an older guest helper that does not support list-ports: must degrade gracefully.
	lg.ports = nil
	lg.portsErr = errors.New("unsupported helper action")
	wOld := a.workloadObservation(context.Background(), b, state, a.desired)
	if wOld != nil {
		t.Fatalf("old helper fallback should yield nil observation when no creds/processes: %+v", wOld)
	}
}
