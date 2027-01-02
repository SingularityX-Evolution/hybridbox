package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *app) waitProgress(format string, args ...any) {
	if !a.json && !a.quiet && a.interactive() && isTerminal(a.out) {
		fmt.Fprintf(a.errout, format+"\n", args...)
	}
}

func createRequestTimedOut(err error) bool {
	var api *client.Error
	var transport net.Error
	return errors.As(err, &api) && api.Status == http.StatusGatewayTimeout || errors.As(err, &transport) && transport.Timeout()
}

// A timed-out node command can be reconciled later. Never resubmit the
// create or synthesize a successful operation from a sandbox observation.
func (a *app) waitCreate(parent context.Context, c *client.Client, created protocol.CreateSandboxResponse, name string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	op := created.Operation
	if !protocol.ValidID(op.ID) {
		return usageError("invalid operation ID")
	}
	id, boxID, revision := op.ID, op.SandboxID, op.ExpectedRevision
	a.waitProgress("sandbox %s: starting VM / waiting for guest agent", boxID)
	stage := "waiting for node confirmation"
	finish := func(err error) error {
		var result any = op
		if created.WorkDiskPolicy == protocol.Ephemeral {
			created.Operation = op
			result = created
		}
		if printErr := a.print(result); err == nil {
			return printErr
		}
		return fmt.Errorf("sandbox %s (%s), check hbx get %s or hbx operations %s: %w", boxID, stage, name, id, err)
	}
	for {
		var next protocol.Operation
		err := c.Do(ctx, "GET", "/v1/operations/"+id, nil, &next, "")
		if err == nil {
			if next.ID != id || next.SandboxID != "" && next.SandboxID != boxID {
				return finish(errors.New("create operation identity changed"))
			}
			op = next
			switch op.State {
			case "succeeded":
				a.waitProgress("sandbox %s ready", boxID)
				return finish(nil)
			case "failed", "error", "cancelled":
				stage = op.State
				return finish(fmt.Errorf("operation %s %s: %s", id, op.State, op.Error))
			}
		} else if ctx.Err() != nil || !createRequestTimedOut(err) {
			return finish(err)
		}
		if err != nil || op.State == "unknown" {
			// Read the exact ID, never a same-name replacement. Only claim
			// background startup with positive evidence from the current VM.
			box, readErr := resolveSandbox(ctx, c, boxID)
			prior := stage
			stage = "startup unconfirmed"
			if readErr != nil {
				return finish(fmt.Errorf("could not verify startup, do not recreate: %w", readErr))
			}
			if box.ID == boxID && (revision == 0 || box.Revision == revision) && !box.AccessRevoked {
				switch {
				case box.Observed == "failed" || box.Observed == "error":
					stage = box.Observed
					return finish(fmt.Errorf("sandbox %s: %s", box.Observed, box.Reason))
				case box.Desired == "running" && box.Observed == "running" && box.Readiness == "ready":
					stage = "running and ready, waiting for operation confirmation"
				case box.Desired == "running" && box.Observed == "running":
					stage = "VM running in background, waiting for guest agent"
				case box.Desired == "running" && (box.Observed == "provisioning" || box.Observed == "starting"):
					stage = "still starting in background, " + box.Observed
				}
			}
			if stage == "startup unconfirmed" {
				if err != nil {
					return finish(err)
				}
				return finish(fmt.Errorf("operation %s result unknown; reconciliation is required, do not recreate", id))
			}
			if stage != prior {
				a.waitProgress("sandbox %s: %s", boxID, stage)
			}
		}
		select {
		case <-ctx.Done():
			return finish(fmt.Errorf("operation %s still pending: %w", id, ctx.Err()))
		case <-time.After(time.Second):
		}
	}
}
