package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ConnectCreator bounds both transport setup and the admission reply. The
// caller owns cancel on success. Only the grant and parent deadlines apply
// after admission, so the setup timer cannot end a healthy stream.
func ConnectCreator(parent context.Context, expires time.Time, connect func(context.Context) (net.Conn, error)) (context.Context, context.CancelFunc, net.Conn, error) {
	ctx, cancel := context.WithDeadline(parent, expires)
	start := time.Now()
	const setupLimit = 4 * time.Second
	timer := time.AfterFunc(setupLimit, cancel)
	conn, err := connect(ctx)
	stopped := timer.Stop()
	now := time.Now()
	if !stopped || !now.Before(start.Add(setupLimit)) || ctx.Err() != nil || !now.Before(expires) || err != nil {
		switch {
		case parent.Err() != nil:
			diag.Mark(parent, "caller_cancel")
		case !now.Before(expires):
			diag.Mark(parent, "grant_expiry")
		case !stopped || !now.Before(start.Add(setupLimit)):
			diag.Record(parent, "connect_4s", start, context.DeadlineExceeded, 0)
		default:
			diag.Record(parent, "dial", start, err, 0)
		}
		cancel()
		if conn != nil {
			conn.Close()
		}
		return nil, nil, nil, errUnavailable
	}

	return ctx, cancel, conn, nil
}

// WatchComputeGrant fences a single stream independently of the creator's
// pulses. Even a successful check that races revocation and consumes its
// entire budget leaves a pending tick: two consecutive budgets fit in 720ms.
// The watchdog also fires when the control client ignores cancellation.
func WatchComputeGrant(ctx context.Context, g protocol.Grant, wire net.Conn, active func() bool, check func(context.Context, CheckRequest, *CheckResult) error) {
	defer wire.Close()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	req := CheckRequest{NodeID: g.TargetNodeID, SandboxID: g.TargetSandboxID, GrantID: g.ID}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if !active() {
			return
		}
		start := time.Now()
		budget, stop := context.WithDeadline(diag.Begin(ctx), start.Add(360*time.Millisecond))
		deadline, _ := budget.Deadline()
		fence := context.AfterFunc(budget, func() { wire.Close() })
		var out CheckResult
		err := checkCompute(budget, check, req, &out)
		valid := fence() && err == nil && budget.Err() == nil && time.Now().Before(deadline) && out.Grant == g && active()
		if !valid && err == nil {
			err = errUnavailable
		}
		diag.Record(budget, "compute_360ms", start, err, 0)
		stop()
		if !valid {
			return
		}
	}
}

// Only this read-only check is repeatable. Never retry a denial, a partial
// response, a new connection failure, or a write such as a registration.
func checkCompute(ctx context.Context, check func(context.Context, CheckRequest, *CheckResult) error, req CheckRequest, out *CheckResult) error {
	var reusedH2, received atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			c, ok := i.Conn.(*tls.Conn)
			reusedH2.Store(i.Reused && ok && c.ConnectionState().NegotiatedProtocol == "h2")
		},
		GotFirstResponseByte: func() { received.Store(true) },
	})
	start := time.Now()
	err := check(traced, req, out)
	if err == nil || ctx.Err() != nil || !reusedH2.Load() || received.Load() ||
		!(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)) {
		return err
	}
	diag.Record(ctx, "stale_check", start, err, 0)
	*out = CheckResult{}
	return check(diag.Begin(ctx), req, out)
}
