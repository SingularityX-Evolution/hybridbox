package diag

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCaptureTimingsScopedAndSanitized(t *testing.T) {
	ctx, snapshot := CaptureTimings(t.Context())
	Mark(t.Context(), "denied")
	Mark(ctx, "private-token.example")
	Record(context.WithoutCancel(ctx), "wait_ok", time.Now(), errors.New("secret.example"), 987654321)
	first := snapshot()
	if len(first) != 1 || first[0].Stage != "wait_ok" || first[0].Reason != "other" {
		t.Fatal("unexpected timing")
	}
	first[0].Stage = "mutated"
	for range 80 {
		Mark(ctx, "shared")
	}
	events := snapshot()
	if len(events) != 48 || events[0].Stage != "wait_ok" || events[47].Stage != "shared" {
		t.Fatal("timeline must be bounded and snapshots independent")
	}
}
