package transport

import (
	"context"
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// PendingSnapshot describes the brief interval between publishing the
// listener under a fresh lease and applying its first commands response.
type PendingSnapshot struct {
	Project string
	Epoch   int64
}

func (*PendingSnapshot) Error() string { return "initial node synchronization pending" }

// Only local reconciliation of an otherwise eligible, running sandbox
// may return this sentinel. All other validation errors remain terminal.
var ErrReconcilePending = errors.New("local sandbox reconciliation pending")
var ErrExecNotReady = errors.New("execution not dispatched: sandbox reconciliation pending")

func (s *Server) validateExec(ctx context.Context, g protocol.Grant, peer string) (protocol.Sandbox, protocol.Service, error) {
	start := time.Now()
	for {
		sb, svc, err := s.validate(ctx, g, peer)
		if !errors.Is(err, ErrReconcilePending) {
			return sb, svc, err
		}
		if time.Since(start) >= 5*time.Second {
			diag.Record(ctx, "wait_ready", start, ErrExecNotReady, 0)
			return sb, svc, ErrExecNotReady
		}
		select {
		case <-ctx.Done():
			return sb, svc, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
