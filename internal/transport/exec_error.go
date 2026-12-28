package transport

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
)

// ExecError retains the cause for programmatic use. Never render a peer
// response or a transport error in a foreground command failure.
type ExecError struct {
	stage, reason string
	cause         error
}

func (e *ExecError) Stage() string  { return e.stage }
func (e *ExecError) Reason() string { return e.reason }
func (e *ExecError) Unwrap() error  { return e.cause }
func (e *ExecError) Error() string {
	return fmt.Sprintf("execution result unknown, outcome=unknown, retryable=false, stage=%s, reason=%s", e.stage, e.reason)
}
func execError(ctx context.Context, stage string, cause error) error {
	var frame *frameError
	reason := diag.Reason(cause)
	if errors.As(cause, &frame) {
		stage = frame.stage
		if frame.reason != "" {
			reason = frame.reason
		}
	}
	if stage == "rejected_pre_dispatch" {
		reason = "denied"
	}
	e := &ExecError{stage, reason, cause}
	diag.Record(ctx, stage, time.Time{}, cause, 0)
	return e
}

type frameError struct {
	stage, reason string
	cause         error
}

func (e *frameError) Error() string { return e.cause.Error() }
func (e *frameError) Unwrap() error { return e.cause }
