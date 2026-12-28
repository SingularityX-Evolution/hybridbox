package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestExecClassificationPrecedesTimeout(t *testing.T) {
	c := transport.NewClient("invalid")
	defer c.Close()
	_, err := c.Exec(t.Context(), protocol.SignedGrant{}, protocol.ExecRequest{})
	detail := classify(errors.Join(context.DeadlineExceeded, err, errors.New("sensitive")))
	if detail.Retryable || detail.Exit != 1 || detail.Outcome != "unknown" || detail.Stage != "dial" || strings.Contains(detail.Message, "sensitive") {
		t.Fatal("unsafe exec classification")
	}
	if d := classify(context.DeadlineExceeded); !d.Retryable || d.Exit != 75 {
		t.Fatal("ordinary timeout changed")
	}
}
