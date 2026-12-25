package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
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
		a.desired.SupportsRevocationEvents = true
		a.eventsWake = make(chan struct{}, 1)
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
		a.desired.SupportsRevocationEvents = true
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

type barrierDialGuest struct {
	*fakeGuest
	onDial func(ctx context.Context, port int) (net.Conn, error)
}

func (b *barrierDialGuest) DialGuest(ctx context.Context, port int) (net.Conn, error) {
	if b.onDial != nil {
		return b.onDial(ctx, port)
	}
	return b.fakeGuest.DialGuest(ctx, port)
}

type trackingCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingCloseConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestAgentDynamicBridgeRebuildBlocksConcurrentAndInFlightDials(t *testing.T) {
	t.Run("rebuild-in-progress-blocks-new-dials", func(t *testing.T) {
		a, _, fg, c := fixture(t)
		a.sshPool = nil
		b := c.Sandbox
		b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-same"
		a.desired.Sandboxes = []protocol.Sandbox{b}
		a.local[b.ID] = observed{
			Revision:   b.Revision,
			Generation: b.Generation,
			State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
		}
		a.guest = func(protocol.GuestEndpoint) guestAPI {
			return &barrierDialGuest{
				fakeGuest: fg,
				onDial: func(context.Context, int) (net.Conn, error) {
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				},
			}
		}

		// During same-BootID rebuild, even a normal application port (3000) is blocked.
		a.beginBridgeRebuild(b.ID, b.BootID)
		g := protocol.Grant{
			ID: "grant-pf", Actor: "alice", Project: b.Project, TargetNodeID: b.NodeID,
			TargetSandboxID: b.ID, TargetGeneration: b.Generation, Action: "port-forward",
			TargetPort: 3000, IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute),
		}
		if err := a.authorize(context.Background(), g); err == nil {
			t.Fatal("authorize allowed port-forward while bridge rebuild was in progress")
		}
		if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000}); err == nil {
			t.Fatal("dial allowed port-forward while bridge rebuild was in progress")
		}

		// Finish rebuild publishing dynamic internal port 42001: 3000 resumes, 42001 blocked.
		a.endBridgeRebuildEgress(b.ID, b.BootID, []int{42001}, true)
		conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000})
		if err != nil {
			t.Fatalf("normal port 3000 failed after rebuild completed: %v", err)
		}
		_ = conn.Close()
		if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 42001}); err == nil {
			t.Fatal("newly published internal bridge port 42001 allowed after rebuild")
		}
	})

	t.Run("in-flight-dial-rejected-after-same-boot-rebuild-switches-port", func(t *testing.T) {
		a, _, fg, c := fixture(t)
		a.sshPool = nil
		b := c.Sandbox
		b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-same"
		a.desired.Sandboxes = []protocol.Sandbox{b}
		a.local[b.ID] = observed{
			Revision:   b.Revision,
			Generation: b.Generation,
			State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
		}

		dialEntered := make(chan struct{})
		dialRelease := make(chan struct{})
		c1, c2 := net.Pipe()
		defer c2.Close()
		tracked := &trackingCloseConn{Conn: c1}

		a.guest = func(protocol.GuestEndpoint) guestAPI {
			return &barrierDialGuest{
				fakeGuest: fg,
				onDial: func(context.Context, int) (net.Conn, error) {
					close(dialEntered)
					<-dialRelease
					return tracked, nil
				},
			}
		}

		// Start dialing port 42002 BEFORE bridge rebuild allocates 42002.
		dialErrCh := make(chan error, 1)
		go func() {
			conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 42002})
			if conn != nil {
				_ = conn.Close()
			}
			dialErrCh <- err
		}()
		<-dialEntered

		// Same-BootID bridge rebuild starts and atomically claims port 42002, bumping bridgeEpoch.
		a.beginBridgeRebuild(b.ID, b.BootID)
		a.endBridgeRebuildStorage(b.ID, b.ID+"/data", b.BootID, []guest.EndpointMapping{
			{Hostname: "meta.internal", LoopbackIP: "127.80.1.2", Port: 6379, ReversePort: 42002},
		}, true)

		// Release the pre-rebuild dial: post-dial verification MUST reject and close tracked conn.
		close(dialRelease)
		if err := <-dialErrCh; err == nil {
			t.Fatal("in-flight dial started before bridge rebuild was not rejected after port switch")
		}
		if !tracked.closed.Load() {
			t.Fatal("rejected in-flight dial leaked guest net.Conn without closing it")
		}
	})
}

func TestAgentRollingRollbackStrict400FallbackAndAlternatingBackends(t *testing.T) {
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
	var backendMode atomic.Int32 // 0 = legacy strict DisallowUnknownFields, 1 = new, 2 = non-port 400 (invalid_status), 3 = 403, 4 = semantic 400 invalid_request ("report too large")
	var reportPosts atomic.Int64
	var newAcceptedPorts atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" && r.URL.Path == "/v1/nodes/self/reports" {
			reportPosts.Add(1)
			switch backendMode.Load() {
			case 0:
				var lr legacyReport
				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				if err := dec.Decode(&lr); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "invalid_request", Message: "invalid JSON request"})
					return
				}
			case 1:
				var rep protocol.Report
				if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				for _, obs := range rep.Observations {
					if obs.Workload != nil && len(obs.Workload.ListeningPorts) > 0 {
						newAcceptedPorts.Add(int64(len(obs.Workload.ListeningPorts)))
					}
				}
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "invalid_status", Message: "bad status"})
				return
			case 3:
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "forbidden", Message: "device revoked"})
				return
			case 4:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "invalid_request", Message: "report too large"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
			return
		}
		d := a.desired
		d.SupportsListeningPorts = backendMode.Load() == 1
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
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-1"
	state := protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID}
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &portListerGuest{fakeGuest: fg, ports: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}}}
	}

	// Step 1: Agent already negotiated SupportsListeningPorts=true, then control plane rolls back to old strict 400!
	a.desired.SupportsListeningPorts = true
	backendMode.Store(0)
	a.observeWorkload(b, state, &protocol.WorkloadObservation{
		ListeningPorts: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
	})
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("rolling rollback to legacy strict 400 failed instead of degrading: %v", err)
	}
	if a.desired.SupportsListeningPorts {
		t.Fatal("SupportsListeningPorts was not cleared after rolling rollback")
	}

	// Step 2: Upgrade back to new control plane -> resumes port reporting.
	backendMode.Store(1)
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("upgrade sync failed: %v", err)
	}
	if !a.desired.SupportsListeningPorts {
		t.Fatal("SupportsListeningPorts did not re-enable on upgraded control plane")
	}
	a.observeWorkload(b, state, &protocol.WorkloadObservation{
		ListeningPorts: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
	})
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("sync with listening ports on upgraded control failed: %v", err)
	}
	if newAcceptedPorts.Load() != 1 {
		t.Fatalf("expected 1 accepted port on new backend, got %d", newAcceptedPorts.Load())
	}

	// Step 3: Alternating old/new backends across 4 syncs must never return fatal error.
	for i := 0; i < 4; i++ {
		backendMode.Store(int32(i % 2))
		a.observeWorkload(b, state, &protocol.WorkloadObservation{
			ListeningPorts: []protocol.ListeningPort{{Port: 3000 + i, Address: "127.0.0.1", Process: "node"}},
		})
		if err := a.sync(context.Background()); err != nil {
			t.Fatalf("alternating backend sync %d (mode=%d) failed: %v", i, i%2, err)
		}
	}

	// Step 4: Non-port 400 (invalid_status), semantic 400 invalid_request ("report too large"),
	// and 403 must NOT retry, must NOT clear SupportsListeningPorts, and MUST fail loudly.
	for _, tc := range []struct {
		name string
		mode int32
	}{{"non-port-400", 2}, {"revoked-403", 3}, {"semantic-400-invalid-request", 4}} {
		a.desired.SupportsListeningPorts = true
		backendMode.Store(tc.mode)
		before := reportPosts.Load()
		a.observeWorkload(b, state, &protocol.WorkloadObservation{
			ListeningPorts: []protocol.ListeningPort{{Port: 3000, Address: "127.0.0.1", Process: "node"}},
		})
		if err := a.sync(context.Background()); err == nil {
			t.Fatalf("%s unexpectedly succeeded", tc.name)
		}
		if reportPosts.Load()-before != 1 {
			t.Fatalf("%s retried %d times, want strictly 1", tc.name, reportPosts.Load()-before)
		}
		if !a.desired.SupportsListeningPorts {
			t.Fatalf("%s falsely cleared SupportsListeningPorts capability", tc.name)
		}
	}
}

func TestAgentRevocationEventsCapabilityNegotiationAndHotUpgrade(t *testing.T) {
	a, _, _, _ := fixture(t)
	a.eventsWake = make(chan struct{}, 1)
	a.eventsTimeoutMS = 2000

	var upgraded atomic.Bool
	var eventHits atomic.Int64
	eventReady := make(chan struct{})
	var eventOnce sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/nodes/self/reports":
			_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
		case "/v1/nodes/self/commands":
			d := a.desired
			d.SupportsRevocationEvents = upgraded.Load()
			_ = json.NewEncoder(w).Encode(d)
		case "/v1/nodes/self/events":
			eventHits.Add(1)
			if !upgraded.Load() {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "forbidden", Message: "endpoint requires user identity"})
				return
			}
			eventOnce.Do(func() { close(eventReady) })
			_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 1, RevokedGrants: []string{"grant-hot-upgrade"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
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
	syncNow := make(chan struct{}, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.watchRevocationEvents(ctx, syncNow)
	}()

	// Phase 1: Legacy control plane (SupportsRevocationEvents == false): zero /events requests!
	if err := a.sync(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if hits := eventHits.Load(); hits != 0 {
		t.Fatalf("legacy control plane without capability received %d /events requests, want 0", hits)
	}

	// Phase 2: In-process upgrade to new control plane -> sync wakes watcher automatically!
	upgraded.Store(true)
	if err := a.sync(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-eventReady:
	case <-time.After(time.Second):
		t.Fatal("upgraded control plane did not activate event watcher in-process")
	}
	select {
	case <-syncNow:
	case <-time.After(time.Second):
		t.Fatal("event watcher did not apply revocation after in-process upgrade")
	}

	// Phase 3: Rollback to legacy 403 pauses watcher without 403 storm and wakes syncNow.
	upgraded.Store(false)
	time.Sleep(100 * time.Millisecond)
	hitsAfterRollback := eventHits.Load()
	time.Sleep(120 * time.Millisecond)
	if delta := eventHits.Load() - hitsAfterRollback; delta > 1 {
		t.Fatalf("watcher looped against 403 legacy control plane (%d extra hits)", delta)
	}
	cancel()
	<-done
}

func TestAgentReportHardCapAndMultiCycleFairRotation(t *testing.T) {
	t.Run("oversized-single-observation-never-breaches-768KiB", func(t *testing.T) {
		a, _, _, _ := fixture(t)
		a.desired.SupportsListeningPorts = true
		hugeProcs := make([]protocol.ProcessObservation, 0, 5000)
		for i := 0; i < 5000; i++ {
			hugeProcs = append(hugeProcs, protocol.ProcessObservation{
				ID:     fmt.Sprintf("proc-%05d", i),
				Status: protocol.ProcessStatus{State: "running", Reason: strings.Repeat("x", 180)},
			})
		}
		a.observations["sbx-0000-huge"] = protocol.Observation{
			SandboxID:  "sbx-0000-huge",
			Revision:   1,
			Generation: 1,
			Runtime:    protocol.RuntimeState{ID: "sbx-0000-huge", State: "running", Ready: true, BootID: "boot-1"},
			Workload:   &protocol.WorkloadObservation{Processes: hugeProcs, CredentialSerial: "cred-1"},
		}
		a.observations["sbx-0001-normal"] = protocol.Observation{
			SandboxID:  "sbx-0001-normal",
			Revision:   1,
			Generation: 1,
			Runtime:    protocol.RuntimeState{ID: "sbx-0001-normal", State: "running", Ready: true, BootID: "boot-1"},
		}
		rep, _, _, _ := a.buildReportWithCursors(context.Background())
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > maxAgentReportBytes {
			t.Fatalf("oversized single observation breached hard cap: %d > %d", len(raw), maxAgentReportBytes)
		}
		if len(rep.Observations) == 0 {
			t.Fatal("expected trimmed lifecycle observation to fit under hard cap")
		}
	})

	t.Run("multi-cycle-sustained-backlog-no-tail-starvation", func(t *testing.T) {
		a, _, _, _ := fixture(t)
		a.desired.SupportsListeningPorts = true
		// 240 sandboxes each ~6 KiB (~1.4 MiB total) so only ~120 fit per 768 KiB report.
		// Re-queue EVERY sandbox before each cycle to simulate sustained high load.
		const total = 240
		procs := make([]protocol.ProcessObservation, 0, 24)
		for i := 0; i < 24; i++ {
			procs = append(procs, protocol.ProcessObservation{
				ID:     fmt.Sprintf("p-%02d", i),
				Status: protocol.ProcessStatus{State: "running", Reason: strings.Repeat("a", 180)},
			})
		}
		seen := make(map[string]int, total)
		for cycle := 0; cycle < 5; cycle++ {
			for i := 0; i < total; i++ {
				id := fmt.Sprintf("sbx-%04d", i)
				a.observations[id] = protocol.Observation{
					SandboxID:  id,
					Revision:   int64(cycle + 1),
					Generation: 1,
					Runtime:    protocol.RuntimeState{ID: id, State: "running", Ready: true, BootID: "boot-1"},
					Workload:   &protocol.WorkloadObservation{Processes: procs},
				}
			}
			rep, sent, nextRes, nextObs := a.buildReportWithCursors(context.Background())
			raw, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) > maxAgentReportBytes {
				t.Fatalf("cycle %d exceeded hard cap: %d > %d", cycle, len(raw), maxAgentReportBytes)
			}
			for id := range sent {
				seen[id]++
			}
			a.resCursor = nextRes
			a.obsCursor = nextObs
		}
		for i := 0; i < total; i++ {
			id := fmt.Sprintf("sbx-%04d", i)
			if seen[id] == 0 {
				t.Fatalf("tail sandbox %s starved across 5 high-load cycles (delivered %d/%d)", id, len(seen), total)
			}
		}
	})
}

func TestAgentEndToEndRealControlRevocationClosesActiveStreamUnder1s(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Real devidp + real control.Server over mTLS HTTPS.
	idpSrv := httptest.NewUnstartedServer(nil)
	idp, err := devidp.New("http://"+idpSrv.Listener.Addr().String(), "sbx")
	if err != nil {
		t.Fatal(err)
	}
	idpSrv.Config.Handler = idp.Handler()
	idpSrv.Start()
	defer idpSrv.Close()

	ctrlState := t.TempDir()
	srv, err := control.New(control.Config{
		StateDir: ctrlState,
		Issuer:   idpSrv.URL,
		ClientID: "sbx",
		Project:  "poc",
		Members:  map[string]string{"alice": "owner", "bob": "operator"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	eventsPollEntered := make(chan struct{})
	var eventsEnteredOnce sync.Once
	wrappedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/nodes/self/events" {
			eventsEnteredOnce.Do(func() { close(eventsPollEntered) })
		}
		srv.Handler().ServeHTTP(w, r)
	})
	httpSrv := httptest.NewUnstartedServer(wrappedHandler)
	httpSrv.TLS, err = srv.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	httpSrv.StartTLS()
	defer httpSrv.Close()

	_, _, serverCAPath, err := srv.TLSFiles()
	if err != nil {
		t.Fatal(err)
	}
	aliceToken := issueDevToken(t, idpSrv.URL, "alice")
	bobToken := issueDevToken(t, idpSrv.URL, "bob")
	aliceClient, err := client.New(client.Config{URL: httpSrv.URL, CAFile: serverCAPath, Token: aliceToken, Project: "poc"})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceClient.Close()
	bobClient, err := client.New(client.Config{URL: httpSrv.URL, CAFile: serverCAPath, Token: bobToken, Project: "poc"})
	if err != nil {
		t.Fatal(err)
	}
	defer bobClient.Close()

	// 2. Enroll real node via /v1/enrollments + /v1/nodes/enroll.
	var enrResp struct {
		Token string `json:"token"`
	}
	if err := aliceClient.Do(ctx, "POST", "/v1/enrollments", map[string]any{"project": "poc", "ttl_seconds": 300}, &enrResp, ""); err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-e2e"}}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	var enrolled protocol.EnrollmentResponse
	if err := aliceClient.Do(ctx, "POST", "/v1/nodes/enroll", protocol.EnrollmentRequest{
		Name: "node-e2e", Token: enrResp.Token,
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	}, &enrolled, ""); err != nil {
		t.Fatal(err)
	}
	nodeDir := t.TempDir()
	certPath := filepath.Join(nodeDir, "device.pem")
	keyPath := filepath.Join(nodeDir, "device-key.pem")
	if err := os.WriteFile(certPath, []byte(enrolled.Certificate), 0600); err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0600); err != nil {
		t.Fatal(err)
	}
	nodeClient, err := client.New(client.Config{
		URL: httpSrv.URL, CAFile: serverCAPath, CertFile: certPath, KeyFile: keyPath,
		NodeID: enrolled.Node.ID, Project: "poc",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeClient.Close()
	grantPubBytes, err := base64.StdEncoding.DecodeString(enrolled.GrantPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Start local in-process DERP relay + real transport.Server wired to agent callbacks.
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	a, _, fg, _ := fixture(t)
	a.cfg.Client = client.Config{NodeID: enrolled.Node.ID, Project: "poc"}
	a.control = nodeClient
	a.public = ed25519.PublicKey(grantPubBytes)
	a.sshPool = nil
	a.eventsWake = make(chan struct{}, 1)
	a.eventsTimeoutMS = 5000
	a.capabilities = []protocol.Capability{{Runtime: "mac-vz", Arch: "arm64", Available: true, NetworkIsolation: true}}
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &barrierDialGuest{
			fakeGuest: fg,
			onDial: func(context.Context, int) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					_, _ = io.Copy(c2, c2)
				}()
				return c1, nil
			},
		}
	}

	tsrv, err := transport.NewServer(ctx, transport.Config{
		NodeID:         enrolled.Node.ID,
		KeyPath:        filepath.Join(t.TempDir(), "tailcat-key.json"),
		Region:         relay.Region,
		GrantPublicKey: a.public,
		Lookup:         a.lookup,
		Authorize:      a.authorize,
		Dial:           a.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tsrv.Close()
	a.transport = tsrv
	go func() { _ = tsrv.Run(ctx) }()

	// Initial sync publishes transport Address + PeerKey + Capabilities and negotiates SupportsRevocationEvents.
	if err := a.sync(ctx); err != nil {
		t.Fatalf("initial agent sync failed: %v", err)
	}
	if !a.desired.SupportsRevocationEvents {
		t.Fatal("real control server did not advertise SupportsRevocationEvents")
	}

	// 4. Create sandbox, mark it running+ready via real report, share with bob ("use").
	var op protocol.Operation
	if err := aliceClient.Do(ctx, "POST", "/v1/sandboxes", protocol.Sandbox{
		Name: "e2e-pf-vm", NodeID: enrolled.Node.ID, Runtime: "mac-vz",
		Environment: protocol.Environment{ID: "dev", Arch: "arm64", Image: "img", ImageSHA256: strings.Repeat("a", 64)},
		Resources:   protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 4},
	}, &op, "e2e-create"); err != nil {
		t.Fatal(err)
	}
	a.pending[op.ID] = protocol.OperationResult{
		OperationID: op.ID, State: "succeeded",
		Runtime: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-e2e"},
	}
	a.local[op.SandboxID] = observed{
		Revision: 1, Generation: 1,
		State: protocol.RuntimeState{ID: op.SandboxID, State: "running", Ready: true, BootID: "boot-e2e"},
	}
	if err := a.sync(ctx); err != nil {
		t.Fatalf("sandbox ready sync failed: %v", err)
	}
	if err := aliceClient.Do(ctx, "POST", "/v1/sandboxes/"+op.SandboxID+"/shares", protocol.SandboxShare{
		Subject: "bob", Permission: "use",
	}, nil, ""); err != nil {
		t.Fatal(err)
	}

	// 5. Issue real port-forward grant for bob and establish a live encrypted tailcat stream.
	tc := transport.NewClient("")
	defer tc.Close()
	var connResp protocol.Connection
	if err := bobClient.Do(ctx, "POST", "/v1/connections", protocol.ConnectionRequest{
		SandboxID: op.SandboxID, Action: "port-forward", TargetPort: 3000, SourcePeerKey: tc.PeerKey(),
	}, &connResp, ""); err != nil {
		t.Fatal(err)
	}
	tc.SetAddress(connResp.Address)
	pfConn, err := tc.PortForward(ctx, connResp.Grant)
	if err != nil {
		t.Fatalf("real tailcat PortForward failed: %v", err)
	}
	defer pfConn.Close()
	if _, err := pfConn.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	echoBuf := make([]byte, 4)
	if _, err := io.ReadFull(pfConn, echoBuf); err != nil || string(echoBuf) != "live" {
		t.Fatalf("active stream echo failed: %q %v", echoBuf, err)
	}

	// 6. Start real watchRevocationEvents (NO periodic sync polling running!), wait on
	// deterministic barrier for /v1/nodes/self/events to enter the handler (plus a benign
	// control read so serveNodeEvents has released Server.mu into its select), then revoke
	// bob's share and verify explicit stream EOF/close (n==0 && err!=nil) in < 1s.
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	syncNow := make(chan struct{}, 4)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		a.watchRevocationEvents(watchCtx, syncNow)
	}()
	select {
	case <-eventsPollEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("watchRevocationEvents did not reach /v1/nodes/self/events")
	}
	var nodesProbe []protocol.Node
	if err := aliceClient.Do(ctx, "GET", "/v1/nodes", nil, &nodesProbe, ""); err != nil {
		t.Fatal(err)
	}

	type readOutcome struct {
		n   int
		err error
		dur time.Duration
	}
	streamClosed := make(chan readOutcome, 1)
	revokeStart := time.Now()
	go func() {
		var b [1]byte
		n, err := pfConn.Read(b[:])
		streamClosed <- readOutcome{n: n, err: err, dur: time.Since(revokeStart)}
	}()

	if err := aliceClient.Do(ctx, "POST", "/v1/sandboxes/"+op.SandboxID+"/shares/revoke", map[string]string{"subject": "bob"}, nil, ""); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-streamClosed:
		if res.n != 0 || res.err == nil {
			t.Fatalf("expected zero-byte closed stream outcome after revocation, got n=%d err=%v", res.n, res.err)
		}
		if res.dur >= time.Second {
			t.Fatalf("active port-forward stream took %v to close after real control revocation (want <1s)", res.dur)
		}
		t.Logf("E2E real control -> event push -> agent -> active tailcat stream closed in %v (err=%v)", res.dur, res.err)
	case <-time.After(2 * time.Second):
		t.Fatal("active port-forward stream did not close after real control plane revocation")
	}

	watchCancel()
	<-watchDone
}

func TestAgentWatchRevocationEventsCursorResetAndTimeoutCommit(t *testing.T) {
	a, _, _, _ := fixture(t)
	a.desired.SupportsRevocationEvents = true
	a.eventsWake = make(chan struct{}, 1)
	a.eventsTimeoutMS = 100

	var calls atomic.Int32
	var seenAfter []string
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAfter = append(seenAfter, r.URL.Query().Get("after"))
		mu.Unlock()
		n := calls.Add(1)
		switch n {
		case 1:
			// Initial delivery advances agent cursor to seq=5.
			_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 5, RevokedGrants: []string{"grant-init"}})
		case 2:
			// Empty timeout returns client's own cursor seq=5 (must NOT advance cursor).
			_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 5})
		case 3:
			// Control plane restarted -> server seq=1 < agent cursor 5!
			// Agent must reset cursor to 1 and wake syncNow.
			_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 1})
		case 4:
			// Next poll must send after=1 (proving cursor reset from 5 -> 1).
			_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 2, RevokedGrants: []string{"grant-after-restart"}})
		default:
			<-r.Context().Done()
		}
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
	syncNow := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.watchRevocationEvents(ctx, syncNow)
	}()

	// Wait until call #4 completes and grant-after-restart is applied.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.RLock()
		has := false
		for _, id := range a.desired.RevokedGrants {
			if id == "grant-after-restart" {
				has = true
				break
			}
		}
		a.mu.RUnlock()
		if has {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	gotAfter := append([]string(nil), seenAfter...)
	mu.Unlock()
	if len(gotAfter) < 4 || gotAfter[0] != "0" || gotAfter[1] != "5" || gotAfter[2] != "5" || gotAfter[3] != "1" {
		t.Fatalf("unexpected after cursor sequence across timeout and control restart: %v", gotAfter)
	}
	// At least 3 syncNow signals: initial revoke, restart reset (5->1), and post-restart revoke.
	if len(syncNow) < 3 {
		t.Fatalf("expected >=3 syncNow wakes (revoke + restart reset + post-restart revoke), got %d", len(syncNow))
	}
}

func TestAgentCrossBootIDBridgeSnapshotMismatchBlocksUntilConsistent(t *testing.T) {
	a, _, fg, c := fixture(t)
	a.sshPool = nil
	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-A"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-A"},
	}

	var guestDialCalls atomic.Int64
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &barrierDialGuest{
			fakeGuest: fg,
			onDial: func(context.Context, int) (net.Conn, error) {
				guestDialCalls.Add(1)
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}
	}

	// Publish new bridge mapping for boot-B BEFORE local readiness / Desired observe boot-B.
	a.beginBridgeRebuild(b.ID, "boot-B")
	a.endBridgeRebuildStorage(b.ID, b.ID+"/data", "boot-B", []guest.EndpointMapping{
		{Hostname: "meta.internal", LoopbackIP: "127.80.1.2", Port: 6379, ReversePort: 42099},
	}, true)

	g := protocol.Grant{
		ID: "grant-pf", Actor: "alice", Project: b.Project, TargetNodeID: b.NodeID,
		TargetSandboxID: b.ID, TargetGeneration: b.Generation, Action: "port-forward",
		TargetPort: 3000, IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute),
	}
	if err := a.authorize(context.Background(), g); err == nil {
		t.Fatal("authorize allowed port-forward across mismatched BootID (local=boot-A, bridge=boot-B)")
	}
	if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000}); err == nil {
		t.Fatal("dial allowed port-forward across mismatched BootID")
	}
	if guestDialCalls.Load() != 0 {
		t.Fatalf("guest DialGuest was invoked %d times despite BootID mismatch", guestDialCalls.Load())
	}

	// invalidateStaleLocalBoot must immediately mark old local readiness not-ready.
	a.invalidateStaleLocalBoot(b.ID, "boot-B")
	if _, _, err := a.lookup(context.Background(), b.ID, ""); err == nil {
		t.Fatal("lookup still reported sandbox ready after invalidateStaleLocalBoot")
	}

	// Once Desired, local observation, and bridge snapshot all agree on boot-B,
	// normal app port 3000 resumes while new internal bridge port 42099 remains blocked.
	b.BootID = "boot-B"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-B"},
	}
	if err := a.authorize(context.Background(), g); err != nil {
		t.Fatalf("authorize denied normal port 3000 after BootID converged: %v", err)
	}
	conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000})
	if err != nil {
		t.Fatalf("dial failed on normal port 3000 after BootID converged: %v", err)
	}
	_ = conn.Close()
	if guestDialCalls.Load() != 1 {
		t.Fatalf("expected 1 guest dial after BootID convergence, got %d", guestDialCalls.Load())
	}
	if _, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 42099}); err == nil {
		t.Fatal("internal bridge port 42099 allowed after BootID converged")
	}
}

func TestAgentInFlightDialClosedOnLocalBootInvalidationWithoutBridgeTable(t *testing.T) {
	a, _, fg, c := fixture(t)
	a.sshPool = nil
	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-A"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-A"},
	}

	// Ensure NO bridge table entry exists for this sandbox.
	a.internalPortsMu.RLock()
	hasBridge := a.internalPorts[b.ID] != nil
	a.internalPortsMu.RUnlock()
	if hasBridge {
		t.Fatal("expected empty internal bridge table for sandbox")
	}

	dialEntered := make(chan struct{})
	dialRelease := make(chan struct{})
	c1, c2 := net.Pipe()
	defer c2.Close()
	tracked := &trackingCloseConn{Conn: c1}

	var dialOnce sync.Once
	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &barrierDialGuest{
			fakeGuest: fg,
			onDial: func(context.Context, int) (net.Conn, error) {
				first := false
				dialOnce.Do(func() {
					first = true
					close(dialEntered)
					<-dialRelease
				})
				if first {
					return tracked, nil
				}
				p1, p2 := net.Pipe()
				_ = p2.Close()
				return p1, nil
			},
		}
	}

	// Start in-flight dial on boot-A and pause inside DialGuest.
	dialErrCh := make(chan error, 1)
	go func() {
		conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000})
		if conn != nil {
			_ = conn.Close()
		}
		dialErrCh <- err
	}()
	<-dialEntered

	// Trigger local boot invalidation WITHOUT publishing any bridge table.
	a.invalidateStaleLocalBoot(b.ID, "boot-B")

	// Release the in-flight boot-A dial: post-dial verification MUST close conn and reject.
	close(dialRelease)
	if err := <-dialErrCh; err == nil {
		t.Fatal("in-flight boot-A dial succeeded after local boot invalidation without bridge table")
	}
	if !tracked.closed.Load() {
		t.Fatal("in-flight boot-A dial leaked guest connection after local boot invalidation")
	}

	// Once local readiness and Desired converge to boot-B, normal app port 3000 recovers.
	b.BootID = "boot-B"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-B"},
	}
	conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000})
	if err != nil {
		t.Fatalf("normal port 3000 failed after boot-B convergence: %v", err)
	}
	_ = conn.Close()
}

type readyBootGuest struct {
	*fakeGuest
	bootID  string
	onReady func()
	onDial  func(context.Context, int) (net.Conn, error)
}

func (g *readyBootGuest) Ready(context.Context) (string, error) {
	if g.onReady != nil {
		g.onReady()
	}
	return g.bootID, nil
}

func (g *readyBootGuest) DialGuest(ctx context.Context, port int) (net.Conn, error) {
	if g.onDial != nil {
		return g.onDial(ctx, port)
	}
	return g.fakeGuest.DialGuest(ctx, port)
}

func TestAgentReadyHostStorageInvalidatesStaleLocalBootBeforeCredentialAndEgress(t *testing.T) {
	a, rt, fg, c := fixture(t)
	a.sshPool = nil
	a.runtimes["mac-vz"] = &hostRuntime{fakeRuntime: rt}
	rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "running", Ready: true}

	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-A"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: "boot-A"},
	}

	dialEntered := make(chan struct{})
	dialRelease := make(chan struct{})
	c1, c2 := net.Pipe()
	defer c2.Close()
	tracked := &trackingCloseConn{Conn: c1}

	a.guest = func(protocol.GuestEndpoint) guestAPI {
		return &readyBootGuest{
			fakeGuest: fg,
			bootID:    "boot-B",
			onDial: func(context.Context, int) (net.Conn, error) {
				close(dialEntered)
				<-dialRelease
				return tracked, nil
			},
		}
	}

	// Start in-flight boot-A dial before host-storage ready detects boot-B.
	dialErrCh := make(chan error, 1)
	go func() {
		conn, err := a.dial(context.Background(), b, protocol.Service{SandboxID: b.ID, Port: 3000})
		if conn != nil {
			_ = conn.Close()
		}
		dialErrCh <- err
	}()
	<-dialEntered

	// Execute real a.ready(...) which routes through readyHostStorage because
	// hostRuntime.CheckHostStorage returns true.
	st, err := a.ready(context.Background(), b, rt.state, nil)
	if err != nil || !st.Ready || st.BootID != "boot-B" {
		close(dialRelease)
		t.Fatalf("readyHostStorage unexpected result: state=%+v err=%v", st, err)
	}

	// Even BEFORE reconcile writes back observeWorkload, readyHostStorage must have
	// invalidated stale local readiness for boot-A and bumped the sandbox epoch.
	if _, _, err := a.lookup(context.Background(), b.ID, ""); err == nil {
		close(dialRelease)
		t.Fatal("lookup remained ready after readyHostStorage observed boot-B")
	}
	close(dialRelease)
	if err := <-dialErrCh; err == nil {
		t.Fatal("in-flight boot-A dial succeeded across readyHostStorage boot change")
	}
	if !tracked.closed.Load() {
		t.Fatal("in-flight boot-A dial leaked connection after readyHostStorage boot change")
	}
}

func TestAgentStopStreamsInvalidatesStaleInFlightCommandsUntilFreshSync(t *testing.T) {
	a, _, _, c := fixture(t)
	b := c.Sandbox
	b.Observed, b.Readiness, b.BootID = "running", "ready", "boot-1"
	a.desired.Sandboxes = []protocol.Sandbox{b}
	a.local[b.ID] = observed{
		Revision:   b.Revision,
		Generation: b.Generation,
		State:      protocol.RuntimeState{ID: b.ID, State: "running", Ready: true, BootID: b.BootID},
	}

	cmdEntered := make(chan struct{})
	cmdRelease := make(chan struct{})
	var cmdMode atomic.Int32 // 0 = first stale paused 200, 1 = transient 503, 2 = fresh 200
	var cmdOnce sync.Once
	baseDesired := a.desired
	baseDesired.SupportsRevocationEvents = true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/nodes/self/reports" {
			if cmdMode.Load() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
			return
		}
		if r.URL.Path == "/v1/nodes/self/commands" {
			switch cmdMode.Load() {
			case 0:
				cmdOnce.Do(func() { close(cmdEntered) })
				<-cmdRelease
				_ = json.NewEncoder(w).Encode(baseDesired)
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				_ = json.NewEncoder(w).Encode(baseDesired)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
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

	g := protocol.Grant{
		ID: "grant-pf", Actor: "alice", Project: b.Project, TargetNodeID: b.NodeID,
		TargetSandboxID: b.ID, TargetGeneration: b.Generation, Action: "port-forward",
		TargetPort: 3000, IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute),
	}

	// 1. Start an earlier sync whose GET /commands pauses after server builds a valid 200.
	staleErrCh := make(chan error, 1)
	go func() {
		staleErrCh <- a.sync(context.Background())
	}()
	<-cmdEntered

	// 2. While stale sync is in flight, StopStreams fires!
	a.applyStopStreams()
	if _, fresh := a.snapshot(); fresh {
		t.Fatal("snapshot still fresh immediately after applyStopStreams")
	}

	// 3. Release the stale pre-stop commands response: MUST be discarded and NOT restore freshness!
	close(cmdRelease)
	if err := <-staleErrCh; err == nil {
		t.Fatal("stale pre-stop sync unexpectedly succeeded after applyStopStreams")
	}
	if _, fresh := a.snapshot(); fresh {
		t.Fatal("late stale commands response overwrote StopStreams invalidation")
	}
	if err := a.authorize(context.Background(), g); err == nil {
		t.Fatal("authorize succeeded after stale commands arrived post-StopStreams")
	}

	// 4. Subsequent sync fails transiently (503): service must remain blocked.
	cmdMode.Store(1)
	if err := a.sync(context.Background()); err == nil {
		t.Fatal("expected transient 503 sync failure")
	}
	if _, fresh := a.snapshot(); fresh {
		t.Fatal("snapshot became fresh after failed post-stop sync")
	}
	if err := a.authorize(context.Background(), g); err == nil {
		t.Fatal("authorize succeeded after failed post-stop sync")
	}

	// 5. Fresh post-stop sync succeeds with valid identity: service recovers cleanly.
	cmdMode.Store(2)
	if err := a.sync(context.Background()); err != nil {
		t.Fatalf("fresh post-stop sync failed: %v", err)
	}
	if _, fresh := a.snapshot(); !fresh {
		t.Fatal("snapshot not fresh after valid post-stop sync")
	}
	if err := a.authorize(context.Background(), g); err != nil {
		t.Fatalf("authorize remained denied after valid post-stop sync: %v", err)
	}
}

func TestAgentEventsCapabilityMismatchIsThrottledInFullLoop(t *testing.T) {
	for _, tc := range []struct {
		name       string
		eventError int
	}{
		{"403-mismatch", http.StatusForbidden},
		{"404-mismatch", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _, _ := fixture(t)
			a.eventsWake = make(chan struct{}, 1)
			a.eventsTimeoutMS = 500
			a.eventsMismatchBase = 60 * time.Millisecond

			var eventsOK atomic.Bool
			var eventHits atomic.Int64
			var commandHits atomic.Int64
			recovered := make(chan struct{})
			var recOnce sync.Once
			baseDesired := a.desired
			baseDesired.SupportsRevocationEvents = true

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/nodes/self/reports":
					_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
				case "/v1/nodes/self/commands":
					commandHits.Add(1)
					_ = json.NewEncoder(w).Encode(baseDesired)
				case "/v1/nodes/self/events":
					eventHits.Add(1)
					if !eventsOK.Load() {
						w.WriteHeader(tc.eventError)
						_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "mismatch", Message: "route mismatch"})
						return
					}
					recOnce.Do(func() { close(recovered) })
					_ = json.NewEncoder(w).Encode(protocol.NodeEvents{Seq: 1, RevokedGrants: []string{"grant-recovered"}})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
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
			syncNow := make(chan struct{}, 1)

			// Full sync loop consuming syncNow + periodic 40ms poll tick.
			syncDone := make(chan struct{})
			go func() {
				defer close(syncDone)
				tick := time.NewTicker(40 * time.Millisecond)
				defer tick.Stop()
				for {
					_ = a.sync(ctx)
					select {
					case <-ctx.Done():
						return
					case <-syncNow:
					case <-tick.C:
					}
				}
			}()
			watchDone := make(chan struct{})
			go func() {
				defer close(watchDone)
				a.watchRevocationEvents(ctx, syncNow)
			}()

			// Run 300ms under sustained commands=true vs events=403/404 mismatch.
			// Without throttling, RTT loop would hit hundreds of times; with exponential
			// 60ms -> 120ms -> 240ms backoff, hits stay strictly bounded (<= 5).
			time.Sleep(300 * time.Millisecond)
			hitsDuringMismatch := eventHits.Load()
			if hitsDuringMismatch == 0 || hitsDuringMismatch > 5 {
				t.Fatalf("%s: expected throttled /events hits in [1,5], got %d (commands=%d)", tc.name, hitsDuringMismatch, commandHits.Load())
			}

			// Fix /events route -> watcher recovers automatically once backoff elapses.
			eventsOK.Store(true)
			select {
			case <-recovered:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: watcher did not recover after /events became healthy", tc.name)
			}
			cancel()
			<-watchDone
			<-syncDone
		})
	}

	t.Run("409-lease-conflict-stops-streams-immediately", func(t *testing.T) {
		a, _, _, _ := fixture(t)
		a.desired.SupportsRevocationEvents = true
		a.eventsWake = make(chan struct{}, 1)
		a.eventsMismatchBase = 50 * time.Millisecond

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "lease_conflict", Message: "lease lost"})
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
		select {
		case <-syncNow:
		case <-time.After(time.Second):
			t.Fatal("409 lease conflict did not wake syncNow")
		}
		if _, fresh := a.snapshot(); fresh {
			t.Fatal("409 lease conflict did not invalidate local policy snapshot")
		}
		cancel()
		<-done
	})
}
