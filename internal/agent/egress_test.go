package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestEgressAuthorizationTracksRevocationGenerationAndPolicyAge(t *testing.T) {
	a, _, _, c := fixture(t)
	if !a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("current sandbox denied")
	}
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation+1) {
		t.Fatal("wrong generation allowed")
	}
	a.desired.Sandboxes[0].AccessRevoked = true
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("revoked sandbox allowed")
	}
	a.desired.Sandboxes[0].AccessRevoked = false
	a.desired.Sandboxes[0].Desired = "stopped"
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("stopping sandbox allowed")
	}
	a.desired.Sandboxes[0].Desired = "running"
	a.refreshed = time.Now().Add(-policyTTL - time.Second)
	if a.egressAllowed(c.Sandbox.ID, c.Sandbox.Generation) {
		t.Fatal("stale policy allowed")
	}
}

func TestEgressPolicyRequiresPrivateKnownConfiguration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	for _, body := range []string{`{"deny_cidrs":["bad"]}`, `{"allow_private":true}`} {
		os.WriteFile(p, []byte(body), 0600)
		if _, err := loadEgressPolicy(p); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	os.WriteFile(p, []byte(`{"deny_hosts":["example.com"],"deny_cidrs":["8.8.8.8/32"]}`), 0600)
	policy, err := loadEgressPolicy(p)
	if err != nil || len(policy.prefixes) != 1 {
		t.Fatalf("valid policy failed %v", err)
	}
	os.Chmod(p, 0644)
	if _, err := loadEgressPolicy(p); err == nil {
		t.Fatal("publicly readable policy accepted")
	}
}

func TestEgressEnvironmentDoesNotMutateCaller(t *testing.T) {
	in := map[string]string{"OTHER": "keep", "https_proxy": ""}
	got := egressEnvironment(in)
	if got["http_proxy"] != guestProxyURL || got["https_proxy"] != "" || got["OTHER"] != "keep" || len(in) != 2 {
		t.Fatal("incorrect proxy defaults")
	}
}

func TestExplicitStopResolvesPendingAllocationEvenIfStopped(t *testing.T) {
	a, rt, _, c := fixture(t)
	c.Operation.Action = "stop"
	c.Sandbox.Desired = "stopped"
	a.desired.Commands = []protocol.Command{c}
	a.desired.Sandboxes = []protocol.Sandbox{c.Sandbox}
	rt.state = protocol.RuntimeState{ID: c.Sandbox.ID, State: "stopped", Reason: "AllocationPending"}
	if err := a.command(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if rt.stops != 1 {
		t.Fatalf("pending cancellation skipped: %d stops", rt.stops)
	}
}
