package egress

import (
	"context"
	"sync/atomic"
)

type streamCountKey struct{}

// WithStreamCount scopes observations to this run, including managed proxy
// preparation. The counter never participates in stream admission or checks.
func WithStreamCount(ctx context.Context) (context.Context, func() int) {
	count := new(atomic.Int64)
	return context.WithValue(ctx, streamCountKey{}, count), func() int { return int(count.Load()) }
}

func countStream(ctx context.Context) func() {
	if count, ok := ctx.Value(streamCountKey{}).(*atomic.Int64); ok {
		count.Add(1)
		return func() { count.Add(-1) }
	}
	return func() {}
}
