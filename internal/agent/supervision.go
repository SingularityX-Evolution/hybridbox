package agent

import (
	"context"
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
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
		if a.cfg.Limits != nil && a.transport != nil && !a.watch.probed {
			if err := a.handoverRPC(ctx, "probe", c.Binding); err != nil {
				return err
			}
			a.mu.RLock()
			probed := a.drain.consumedProbe != ""
			a.mu.RUnlock()
			if !probed {
				return upgrader.ErrUnhealthy
			}
			a.watch.probed = true
		}
		c.Probed = a.watch.probed
		a.watch.cycle = c
		return s.Emit(c, false, false)
	}
	drained := a.freezeIfIdle(time.Now())
	a.watch.cycle = c
	return s.Emit(c, drained, false)
}

func (a *agent) handoverRPC(ctx context.Context, path string, b protocol.Handover) error {
	sub, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	var confirmed protocol.Handover
	if err := a.control.Do(sub, "POST", "/v1/nodes/self/lease/"+path, b, &confirmed, ""); err != nil {
		return err
	}
	if confirmed != b {
		return upgrader.ErrUnhealthy
	}
	return nil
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
				if err := a.handoverRPC(ctx, "ready", a.watch.cycle.Binding); err != nil {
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
		a.sampleDrain(ctx, a.nodeStatus(ctx))
		if cmd.Attempt == "" || cmd.Attempt != c.Binding.AttemptID || !c.Valid() || !a.beginRelease(cmd.Attempt) {
			a.cancelDrain()
			return false, a.cfg.Supervisor.Emit(c, false, false)
		}
		if a.cfg.Limits != nil {
			req := protocol.PlannedRelease{Handover: c.Binding, Nonce: protocol.NewID("nonce")}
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
				if errors.As(err, &api) && (api.Code == "node_busy" || api.Status == 404 || api.Status == 403) {
					a.mu.Lock()
					a.drain.releasing = false
					a.cancelDrainLocked()
					a.mu.Unlock()
					return false, a.cfg.Supervisor.Emit(c, false, false)
				}
				if i == 1 {
					return false, upgrader.ErrUnhealthy
				}
			}
		}
		return true, a.cfg.Supervisor.Emit(c, true, true)
	default:
		return false, errors.New("invalid agent supervisor command")
	}
	return false, nil
}
