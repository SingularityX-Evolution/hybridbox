package transport

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestExecReadinessDeadlineAndLeaseFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := testState()
		s := policyServer(b)
		g := testGrant()
		g.Action, g.ServiceID, g.TargetLeaseEpoch = "exec", "", 7
		s.cfg.Lookup = func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return protocol.Sandbox{}, protocol.Service{}, &PendingSnapshot{Project: b.Project, Epoch: 7}
		}
		start := time.Now()
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); !errors.Is(err, ErrExecNotReady) || time.Since(start) != 5*time.Second {
			t.Fatal("missing bounded wait")
		}
		g.TargetLeaseEpoch++
		start = time.Now()
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); err == nil || errors.Is(err, ErrExecNotReady) || time.Since(start) != 0 {
			t.Fatal("lease denial waited")
		}
		s.cfg.Lookup = func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
			return b, protocol.Service{}, ErrReconcilePending
		}
		s.cfg.Authorize = func(context.Context, protocol.Grant) error { return errors.New("revoked") }
		if _, _, err := s.validateExec(t.Context(), g, g.SourcePeerKey); err == nil || errors.Is(err, ErrExecNotReady) || time.Since(start) != 0 {
			t.Fatal("revocation waited")
		}
	})
}
