package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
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
	a.desired.SupportsListeningPorts = true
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

func TestAgentDynamicInternalBridgePortsProtectedAndReleased(t *testing.T) {
	a, _, fg, c := fixture(t)
	a.desired.SupportsListeningPorts = true
	b := c.Sandbox
	b.Observed = "running"
	b.Readiness = "ready"
	b.BootID = "boot-one"
	b.NetworkPolicy = &protocol.NetworkPolicy{
		VsockForwards: []protocol.VsockForward{{GuestPort: 80, HostEndpointKey: "web-bridge"}},
	}
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
	}

	// Register dynamic storage ReversePort (41234) and dynamic mac-vz low-port upstream (41999).
	a.setStorageInternalPorts(b.ID, b.ID+"/data", b.BootID, []guest.EndpointMapping{
		{Hostname: "meta.internal", LoopbackIP: "127.80.1.2", Port: 6379, ReversePort: 41234},
	})
	a.setEgressInternalPorts(b.ID, b.BootID, []int{80, 41999})

	lg := &portListerGuest{
		fakeGuest: fg,
		ports: []protocol.ListeningPort{
			{Port: 80, Address: "127.0.0.1", Process: "helper"},
			{Port: 3000, Address: "127.0.0.1", Process: "node"},
			{Port: 41234, Address: "127.0.0.1", Process: "sshd"},
			{Port: 41999, Address: "127.0.0.1", Process: "sshd"},
		},
	}
	a.guest = func(protocol.GuestEndpoint) guestAPI { return lg }

	// 1. Discovery must hide configured port (80) and both dynamic internal ports (41234, 41999).
	state := protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}
	w := a.workloadObservation(context.Background(), b, state, a.desired)
	if w == nil || len(w.ListeningPorts) != 1 || w.ListeningPorts[0].Port != 3000 {
		t.Fatalf("discovery leaked internal bridge ports: %+v", w)
	}

	// 2. Authorize and dial must reject configured + dynamic internal ports, and allow app port 3000.
	mkGrant := func(port int) protocol.Grant {
		return protocol.Grant{
			ID: "grant-pf", Actor: "alice", Project: b.Project, TargetNodeID: b.NodeID,
			TargetSandboxID: b.ID, TargetGeneration: b.Generation, Action: "port-forward",
			TargetPort: port, IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute),
		}
	}
	for _, blocked := range []int{80, 41234, 41999} {
		if err := a.authorize(context.Background(), mkGrant(blocked)); err == nil {
			t.Fatalf("internal port %d was authorized", blocked)
		}
		if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: blocked}); err == nil {
			t.Fatalf("internal port %d passed agent.dial", blocked)
		}
	}
	if err := a.authorize(context.Background(), mkGrant(3000)); err != nil {
		t.Fatalf("normal app port 3000 denied: %v", err)
	}

	// 3. After tearing down dynamic forwards, released ephemeral ports are no longer blocked.
	a.closeForwards(b.ID)
	for _, released := range []int{41234, 41999} {
		if err := a.authorize(context.Background(), mkGrant(released)); err != nil {
			t.Fatalf("released port %d remained blocked: %v", released, err)
		}
	}
	// Configured VsockForward port 80 remains blocked by NetworkPolicy.
	if err := a.authorize(context.Background(), mkGrant(80)); err == nil {
		t.Fatal("configured VsockForward port 80 allowed after closeForwards")
	}
}

func TestAgentListeningPortsCapabilityNegotiationWithLegacyControlPlane(t *testing.T) {
	// Strict legacy report schema WITHOUT ListeningPorts to prove zero 400 exits on rolling upgrade.
	type legacyWorkload struct {
		Processes        []protocol.ProcessObservation `json:"processes,omitempty"`
		CredentialSerial string                        `json:"credential_serial,omitempty"`
	}
	type legacyObservation struct {
		Revision   int64                 `json:"revision"`
		SandboxID  string                `json:"sandbox_id"`
		Generation int64                 `json:"generation"`
		Runtime    protocol.RuntimeState `json:"runtime"`
		Workload   *legacyWorkload       `json:"workload,omitempty"`
	}
	type legacyReport struct {
		Status       *protocol.NodeStatus       `json:"status,omitempty"`
		LeaseEpoch   int64                      `json:"lease_epoch,omitempty"`
		InstanceID   string                     `json:"instance_id,omitempty"`
		Capabilities []protocol.Capability      `json:"capabilities,omitempty"`
		Address      string                     `json:"address,omitempty"`
		PeerKey      string                     `json:"peer_key,omitempty"`
		Results      []protocol.OperationResult `json:"results,omitempty"`
		Observations []legacyObservation        `json:"observations,omitempty"`
	}

	a, _, fg, c := fixture(t)
	var supportsPorts atomic.Bool
	var sawPorts atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" && r.URL.Path == "/v1/nodes/self/reports" {
			if !supportsPorts.Load() {
				var lr legacyReport
				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				if err := dec.Decode(&lr); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "invalid_request", Message: err.Error()})
					return
				}
			} else {
				var rep protocol.Report
				if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				for _, obs := range rep.Observations {
					if obs.Workload != nil && len(obs.Workload.ListeningPorts) > 0 {
						sawPorts.Add(int64(len(obs.Workload.ListeningPorts)))
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
			return
		}
		d := a.desired
		d.SupportsListeningPorts = supportsPorts.Load()
		_ = json.NewEncoder(w).Encode(d)
	}))
	defer srv.Close()

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := client.New(client.Config{URL: srv.URL, CAFile: ca, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	a.control = ctrl

	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-one"
	state := protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &portListerGuest{
			fakeGuest: fg,
			ports:     []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
		}
	}

	// Phase 1: Old control plane (SupportsListeningPorts == false).
	// Even if a queued observation carries ListeningPorts, buildReport strips them before POST.
	a.desired.SupportsListeningPorts = false
	a.observeWorkload(b, state, &protocol.WorkloadObservation{
		ListeningPorts: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
	})
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("new agent failed against legacy control plane: %v", err)
	}

	// Phase 2: Upgraded control plane advertises SupportsListeningPorts == true.
	supportsPorts.Store(true)
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("sync against upgraded control plane failed: %v", err)
	}
	w := a.workloadObservation(context.Background(), b, state, a.desired)
	if w == nil || len(w.ListeningPorts) != 1 {
		t.Fatalf("expected listening ports after capability negotiation: %+v", w)
	}
	a.observeWorkload(b, state, w)
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("report with listening ports failed: %v", err)
	}
	if sawPorts.Load() != 1 {
		t.Fatalf("upgraded control plane received %d ports, want 1", sawPorts.Load())
	}
}

func TestAgentWatchRevocationEventsImmediateAnd404Fallback(t *testing.T) {
	t.Run("immediate-push-and-reconnect", func(t *testing.T) {
		a, _, _, _ := fixture(t)
		var mu sync.Mutex
		var attempts int
		waitCh := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/nodes/self/events" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			mu.Lock()
			attempts++
			n := attempts
			mu.Unlock()
			if n == 1 {
				// Simulate transient disconnect on first poll.
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if n == 2 {
				select {
				case <-waitCh:
				case <-r.Context().Done():
					return
				}
				_ = json.NewEncoder(w).Encode(protocol.NodeEvents{
					Seq:           1,
					RevokedGrants: []string{"grant-revoked-fast"},
				})
				return
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		ctrl, err := client.New(client.Config{URL: srv.URL, CAFile: ca, Token: "test-token"})
		if err != nil {
			t.Fatal(err)
		}
		defer ctrl.Close()
		a.control = ctrl

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		syncNow := make(chan struct{}, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.watchRevocationEvents(ctx, syncNow)
		}()

		// Wait briefly for reconnect into attempt 2, then fire revocation.
		time.Sleep(350 * time.Millisecond)
		start := time.Now()
		close(waitCh)

		select {
		case <-syncNow:
		case <-time.After(time.Second):
			t.Fatal("revocation event did not wake agent within 1s")
		}
		if time.Since(start) > 500*time.Millisecond {
			t.Fatalf("revocation propagation too slow: %v", time.Since(start))
		}
		a.mu.RLock()
		revoked := append([]string(nil), a.desired.RevokedGrants...)
		a.mu.RUnlock()
		found := false
		for _, id := range revoked {
			if id == "grant-revoked-fast" {
				found = true
			}
		}
		if !found {
			t.Fatalf("revoked grant not applied immediately: %v", revoked)
		}
		cancel()
		<-done
	})

	t.Run("legacy-404-exits-cleanly", func(t *testing.T) {
		a, _, _, _ := fixture(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "not_found", Message: "endpoint not found"})
		}))
		defer srv.Close()
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		ctrl, err := client.New(client.Config{URL: srv.URL, CAFile: ca, Token: "test-token"})
		if err != nil {
			t.Fatal(err)
		}
		defer ctrl.Close()
		a.control = ctrl

		done := make(chan struct{})
		go func() {
			defer close(done)
			a.watchRevocationEvents(context.Background(), nil)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("404 legacy control plane did not gracefully stop event watcher")
		}
	})
}

func TestAgentReportByteBudgetTrimsOptionalPortsUnder1MiB(t *testing.T) {
	a, _, _, c := fixture(t)
	a.desired.SupportsListeningPorts = true
	a.pending[c.Operation.ID] = protocol.OperationResult{
		OperationID: c.Operation.ID,
		State:       "succeeded",
		Runtime:     protocol.RuntimeState{ID: c.Sandbox.ID, State: "running", Ready: true, BootID: "boot-1"},
	}

	ports := make([]protocol.ListeningPort, 0, protocol.MaxListeningPorts)
	for p := 10000; p < 10000+protocol.MaxListeningPorts; p++ {
		ports = append(ports, protocol.ListeningPort{Port: p, Address: "127.0.0.1", Process: "dev-server-proc"})
	}
	for i := 0; i < 800; i++ {
		id := fmt.Sprintf("sbx-%04d", i)
		a.observations[id] = protocol.Observation{
			SandboxID:  id,
			Revision:   1,
			Generation: 1,
			Runtime:    protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: "boot-1"},
			Workload:   &protocol.WorkloadObservation{ListeningPorts: ports},
		}
	}

	rep, sent := a.buildReport(context.Background())
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxAgentReportBytes {
		t.Fatalf("report exceeded byte budget: %d > %d", len(raw), maxAgentReportBytes)
	}
	if len(rep.Results) != 1 || rep.Results[0].OperationID != c.Operation.ID {
		t.Fatalf("operation results dropped under observation budget: %+v", rep.Results)
	}
	if len(rep.Observations) == 0 || len(sent) != len(rep.Observations) {
		t.Fatalf("unexpected sent observations count: obs=%d sent=%d", len(rep.Observations), len(sent))
	}
	if bytes.Contains(raw, []byte("listening_ports")) {
		t.Fatal("expected optional listening_ports to be trimmed first when over budget")
	}
}
