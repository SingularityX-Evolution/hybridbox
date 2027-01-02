package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

// Only the sync loop receives commands. In particular there can be no report
// racing a planned release, and no further poll after a successful release.
type Supervisor struct {
	Trial    string
	Recovery bool
	Commands <-chan WatchCommand
	Emit     func(upgrader.AgentCycle, bool, bool) error
}
type WatchCommand struct {
	Action  string
	Attempt string
	Expires time.Time
}
type watchState struct {
	instance  string
	trial     bool
	startPool func() error
	cycle     upgrader.AgentCycle
	probed    bool
	prepared  bool
}

func (a *agent) cycle(r protocol.Report, receipt protocol.ReportReceipt) upgrader.AgentCycle {
	a.mu.RLock()
	defer a.mu.RUnlock()
	b := protocol.Handover{Project: a.cfg.Client.Project, NodeID: a.cfg.Client.NodeID, InstanceID: a.watch.instance, LeaseEpoch: r.LeaseEpoch, AttemptID: a.drain.attempt}
	return upgrader.AgentCycle{Binding: b, Receipt: receipt, Transport: a.transport != nil, Mode: a.cfg.UpdateMode}
}

func (a *agent) watchSync(ctx context.Context, d protocol.Desired, c upgrader.AgentCycle) error {
	s := a.cfg.Supervisor
	if s == nil {
		return nil
	}
	c.CommandsEpoch = d.LeaseEpoch
	a.watch.cycle = c
	if c.Binding.AttemptID == "" {
		return s.Emit(c, false, false)
	}
	// Use a separate short mTLS request per cycle. Never disturb the existing
	// long poll or infer a healthy stream from a running goroutine.
	var events *protocol.NodeEvents
	sub, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := a.control.Do(sub, "GET", a.eventsPath(0, 0, 50), nil, &events, "")
	cancel()
	if err != nil || events == nil || events.StopStreams || !d.SupportsRevocationEvents {
		if events != nil && events.StopStreams {
			a.applyStopStreams()
		}
		return errors.New("handover event synchronization failed")
	}
	if a.transport != nil {
		a.applyImmediateRevocations(events.RevokedGrants, events.RevokedLinks)
	}
	c.EventsSynced = true
	if !c.Valid() {
		return errors.New("invalid report receipt")
	}
	if a.watch.trial {
		a.mu.RLock()
		idle := a.quietLocked() && !a.refreshed.IsZero() && a.desired.LeaseEpoch == c.Binding.LeaseEpoch
		a.mu.RUnlock()
		if !idle {
			return upgrader.ErrUnhealthy
		}
		if a.cfg.Limits != nil && !a.watch.prepared {
			// If the success reply was lost, a new report can show that the
			// control service already verified this epoch. Still require local
			// nonce consumption AND a matching server-side readiness check.
			if a.transport != nil && !a.watch.probed {
				if c.Receipt.AccessLeaseEpoch != c.Binding.LeaseEpoch || !a.sawChallenge() {
					if err := a.handoverRPC(ctx, "probe", c.Binding); err != nil {
						return err
					}
				}
				if !a.sawChallenge() {
					return upgrader.ErrUnhealthy
				}
				a.watch.probed = true
			}
			if err := a.handoverRPC(ctx, "ready?check=1", c.Binding); err != nil {
				return err
			}
			a.watch.prepared = true
		}
		c.Probed = a.watch.probed
		a.watch.cycle = c
		return s.Emit(c, false, false)
	}
	drained := a.freezeIfIdle(time.Now())
	a.watch.cycle = c
	return s.Emit(c, drained, false)
}

func (a *agent) sawChallenge() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.drain.consumedProbes) > 0
}

var errRetryHandover = errors.New("temporary handover failure")

func retryableHandover(err error) bool {
	var api *client.Error
	if errors.As(err, &api) {
		return api.Status == 429 || api.Status == 408 || api.Status >= 500
	}
	var transport net.Error
	return errors.As(err, &transport) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

func (a *agent) handoverRPC(ctx context.Context, path string, b protocol.Handover) error {
	timeout := 4 * time.Second
	if path == "probe" {
		timeout = 16 * time.Second
	}
	sub, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var confirmed protocol.Handover
	if err := a.control.Do(sub, "POST", "/v1/nodes/self/lease/"+path, b, &confirmed, ""); err != nil {
		if retryableHandover(err) {
			return errors.Join(errRetryHandover, err)
		}
		return err
	}
	if confirmed != b {
		return upgrader.ErrUnhealthy
	}
	return nil
}

// Keep the local barrier closed on a lost post-commit reply. The readiness
// check already succeeded within the trial window. Retrying this idempotent
// admission change cannot extend or restart the watchdog's health budget.
func (a *agent) openAdmission(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, upgrader.Window)
	defer cancel()
	binding := a.watch.cycle.Binding
	for {
		err := a.handoverRPC(ctx, "ready", binding)
		if !errors.Is(err, errRetryHandover) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		if err := a.sync(ctx); err != nil {
			return err
		}
		if a.watch.cycle.Binding != binding {
			return upgrader.ErrUnhealthy
		}
	}
}

func (a *agent) rejectRelease(c upgrader.AgentCycle) error {
	a.mu.Lock()
	a.drain.releasing = false
	a.cancelDrainLocked()
	a.mu.Unlock()
	return a.cfg.Supervisor.Emit(c, false, false)
}

func (a *agent) watchCommand(ctx context.Context, cmd WatchCommand) (bool, error) {
	switch cmd.Action {
	case "drain":
		a.requestDrain(cmd.Attempt, cmd.Expires)
	case "open":
		if a.watch.trial {
			if cmd.Attempt != a.cfg.Supervisor.Trial {
				return false, upgrader.ErrUnhealthy
			}
			if a.cfg.Limits != nil {
				if err := a.openAdmission(ctx); err != nil {
					return false, err
				}
			}
			if a.watch.startPool != nil {
				if err := a.watch.startPool(); err != nil {
					return false, err
				}
				a.watch.startPool = nil
			}
			a.mu.Lock()
			a.watch.trial = false
			a.mu.Unlock()
		}
		a.cancelDrain()
	case "release":
		c := a.watch.cycle
		status := a.nodeStatus(ctx)
		a.sampleDrain(ctx, status, false)
		if cmd.Attempt == "" || cmd.Attempt != c.Binding.AttemptID || !c.Valid() || !a.beginRelease(cmd.Attempt) {
			a.cancelDrain()
			return false, a.cfg.Supervisor.Emit(c, false, false)
		}
		req := protocol.PlannedRelease{Handover: c.Binding, Nonce: protocol.NewID("nonce")}
		if mac, ok := a.runtimes[nativeRuntime()].(*macvz.Adapter); ok {
			if status == nil || status.EphemeralUsage == nil {
				return false, a.rejectRelease(c)
			}
			req.RuntimeSnapshot = status.EphemeralUsage.Snapshot
			var check protocol.RollbackReport
			sub, cancel := context.WithTimeout(ctx, 4*time.Second)
			err := a.control.Do(sub, "POST", "/v1/nodes/self/ephemeral-rollback/preflight", req.RollbackRequest, &check, "")
			cancel()
			if err != nil || !cleanDeviceReport(check) || check.Verified {
				return false, a.rejectRelease(c)
			}
			req.Snapshot = check.Snapshot
			// Close the interval between sampling status and surrendering the lease.
			// An ambiguous RPC result must still take the normal shutdown path.
			var stop, called bool
			var releaseErr error
			_, err = mac.Rollback(ctx, req.RuntimeSnapshot, nil, func() error {
				called = true
				stop, releaseErr = a.finishRelease(ctx, c, req)
				return nil
			})
			if !called || err != nil {
				return false, a.rejectRelease(c)
			}
			return stop, releaseErr
		}
		return a.finishRelease(ctx, c, req)
	default:
		return false, errors.New("invalid agent supervisor command")
	}
	return false, nil
}

func (a *agent) finishRelease(ctx context.Context, c upgrader.AgentCycle, req protocol.PlannedRelease) (bool, error) {
	if a.cfg.Limits != nil {
		// A lost reply may mean the lease has already been surrendered. Repeat
		// only that exact CAS. Never resume business on an ambiguous response.
		for i := 0; i < 2; i++ {
			var released protocol.PlannedRelease
			sub, cancel := context.WithTimeout(ctx, 4*time.Second)
			err := a.control.Do(sub, "POST", "/v1/nodes/self/lease/release", req, &released, "")
			cancel()
			if err == nil && released == req {
				break
			}
			var api *client.Error
			if errors.As(err, &api) && (api.Code == "rollback_blocked" || api.Code == "node_busy" || api.Code == "handover_throttled" || api.Status == 404 || api.Status == 403) {
				return false, a.rejectRelease(c)
			}
			if i == 1 {
				// Never emit a release receipt on an ambiguous result. Normal
				// shutdown lets the supervisor recover only the previous image.
				return true, nil
			}
		}
	}
	return true, a.cfg.Supervisor.Emit(c, true, true)
}
