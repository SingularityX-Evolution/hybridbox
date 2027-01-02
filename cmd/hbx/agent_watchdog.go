package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func (c *daemonChild) agentCommand(action string, j upgrader.Journal) error {
	return json.NewEncoder(c.commands).Encode(struct {
		Action, Attempt string
		Expires         time.Time
	}{action, j.Attempt, j.Expires})
}

func (a *app) watchAgent(ctx context.Context, w *supervisor) error {
	var pending string
	var announced bool
	var mode component.Mode
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.child.done:
			return upgrader.ErrUnhealthy
		case beat, ok := <-w.child.beats:
			if !ok || beat.Agent == nil || beat.Released {
				return upgrader.ErrUnhealthy
			}
			if !announced {
				announced = true
				if err := a.status("Connected"); err != nil {
					return err
				}
			}
			mode = beat.Agent.Mode
			if !beat.Agent.ReceiptMatches() {
				mode = ""
			}
			if pending != "" && beat.Agent.Binding.AttemptID == pending && beat.Drained {
				if err := w.replaceAgent(ctx, *beat.Agent); err != nil {
					return err
				}
				pending = ""
			} else if pending != "" && beat.Agent.Binding.AttemptID == "" {
				pending = ""
			}
		case <-tick.C:
			st, err := w.s.Load()
			if err != nil || st.Journal.Phase != upgrader.Draining || pending != "" && pending != st.Journal.Attempt || !w.s.AgentAllowed(&st, mode, time.Now()) {
				if pending != "" {
					if err = w.child.agentCommand("open", st.Journal); err != nil {
						return err
					}
					pending = ""
				}
				continue
			}
			if pending == "" && w.s.CanSwitch(&st, time.Now()) == nil {
				pending = st.Journal.Attempt
				if err = w.child.agentCommand("drain", st.Journal); err != nil {
					return err
				}
			}
		}
	}
}

// The old process performs its own final locked check and CAS. Only a
// matching receipt AND successful process exit allow the first rename.
func (w *supervisor) replaceAgent(ctx context.Context, c upgrader.AgentCycle) error {
	cancel := func() error { return w.child.agentCommand("open", upgrader.Journal{}) }
	lock, err := w.s.Lock()
	if err != nil {
		return cancel()
	}
	defer lock.Close()
	st, err := w.s.Load()
	if err != nil {
		return cancel()
	}
	if err = w.s.FenceAgent(&st, c, time.Now()); err != nil {
		// Preserve the serving child on a denied background drain, but expose
		// the same structured blockers as the foreground command.
		var blocked *protocol.RollbackReport
		if w.stderr != nil && errors.As(err, &blocked) {
			_ = json.NewEncoder(w.stderr).Encode(blocked)
		}
		return cancel()
	}
	old := w.child
	// Only a validated release frame authorizes the candidate. EOF, a
	// broken pipe or an uncertain RPC still permit recovery after Wait.
	confirmed := false
	deadline := time.NewTimer(agentStopGrace)
	defer deadline.Stop()
	if err = old.agentCommand("release", st.Journal); err == nil {
	receipts:
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-deadline.C:
				if old.alive() {
					return w.s.Manual(&st)
				}
				break receipts
			case beat, ok := <-old.beats:
				if !ok || beat.Agent == nil {
					break receipts
				}
				if !beat.Drained && !beat.Released {
					if err = w.s.CancelFence(&st); err != nil {
						return err
					}
					return cancel()
				}
				if !beat.Released {
					continue
				}
				confirmed = beat.Drained && beat.Agent.Valid() && beat.Agent.Binding == c.Binding && beat.Agent.Transport == c.Transport
				break receipts
			}
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-deadline.C:
		if old.alive() {
			return w.s.Manual(&st)
		}
	case <-old.done:
	}
	_ = old.commands.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err = upgrader.ErrUnhealthy
	if confirmed && old.exitErr == nil {
		if err = w.s.Switch(&st, w.now, time.Now()); err == nil {
			err = w.trial(ctx, &st)
		}
	}
	if err != nil {
		if err = w.recover(ctx, &st); err != nil {
			return err
		}
	}
	return w.child.agentCommand("open", st.Journal)
}
