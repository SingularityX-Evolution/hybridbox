package diag

import (
	"context"
	"sync"
	"time"
)

// Timing excludes event values, identifiers, request data and raw errors.
type Timing struct {
	Stage, Reason    string
	AtUS, DurationUS int64
}

type timelineKey struct{}

type timeline struct {
	mu     sync.Mutex
	start  time.Time
	events []Timing
}

// CaptureTimings collects the first 48 allowlisted stages in this context
// only. Tests can inspect them on failure without enabling global diagnostics.
func CaptureTimings(ctx context.Context) (context.Context, func() []Timing) {
	trace := &timeline{start: time.Now()}
	return context.WithValue(ctx, timelineKey{}, trace), func() []Timing {
		trace.mu.Lock()
		defer trace.mu.Unlock()
		return append([]Timing(nil), trace.events...)
	}
}

func (trace *timeline) add(e event, start, now time.Time) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if len(trace.events) < 48 {
		trace.events = append(trace.events, Timing{Stage: e.Stage, Reason: e.Reason, AtUS: now.Sub(trace.start).Microseconds(), DurationUS: now.Sub(start).Microseconds()})
	}
}
