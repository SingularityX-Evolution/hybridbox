package bds

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrFenced = errors.New("bds: writer lease is no longer valid")

// LeaseFence is local to a writer session. elapsed measures monotonic time
// since construction. Never serialize a deadline or compare wall timestamps.
type LeaseFence struct {
	mu      sync.Mutex
	elapsed func() time.Duration
	epoch   uint64
	until   time.Duration
	expired bool
	session context.Context
	cancel  context.CancelFunc
}

func NewLeaseFence(epoch uint64, ttl time.Duration) *LeaseFence {
	start := time.Now()
	return newLeaseFence(epoch, ttl, func() time.Duration { return time.Since(start) })
}

func newLeaseFence(epoch uint64, ttl time.Duration, elapsed func() time.Duration) *LeaseFence {
	ctx, cancel := context.WithCancel(context.Background())
	f := &LeaseFence{epoch: epoch, until: ttl, elapsed: elapsed, session: ctx, cancel: cancel}
	if epoch == 0 || ttl <= 0 {
		cancel()
	}
	return f
}

// Renew extends a live lease. A higher epoch fences all previous bindings.
// An expired or revoked fence can never be revived, even at a higher epoch.
func (f *LeaseFence) Renew(epoch uint64, ttl time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.elapsed()
	if now >= f.until {
		f.expired = true
	}
	if f.session.Err() != nil || f.expired || epoch < f.epoch || ttl <= 0 || now+ttl <= now || (epoch == f.epoch && now+ttl <= f.until) {
		return ErrFenced
	}
	if epoch != f.epoch {
		f.cancel()
		f.session, f.cancel = context.WithCancel(context.Background())
	}
	f.epoch, f.until = epoch, now+ttl
	return nil
}

func (f *LeaseFence) Revoke() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancel()
}

// A response from an old upload must never revoke a successor session.
func (f *LeaseFence) revokeEpoch(epoch uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.epoch == epoch {
		f.cancel()
	}
}

func (f *LeaseFence) binding(epoch uint64) (context.Context, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	left := f.until - f.elapsed()
	if left <= 0 {
		f.expired = true
	}
	if epoch != f.epoch || f.expired || f.session.Err() != nil {
		return nil, 0, ErrFenced
	}
	return f.session, left, nil
}

func (f *LeaseFence) CheckWrite(epoch uint64) error {
	_, _, err := f.binding(epoch)
	return err
}

func (f *LeaseFence) CheckRead(epoch uint64) error { return f.CheckWrite(epoch) }

func (o Options) check(read bool) error {
	if o.Fence == nil {
		return nil
	}
	if read {
		if o.AllowStaleReads {
			return nil
		}
		return o.Fence.CheckRead(o.WriterEpoch)
	}
	return o.Fence.CheckWrite(o.WriterEpoch)
}

// Pass the check through to the last mutation boundary, including retries
// and time spent waiting for the backend's transaction lock.
type fenceKey struct{}

func (o Options) guarded(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if o.Fence == nil {
		return ctx, func() {}, nil
	}
	session, _, err := o.Fence.binding(o.WriterEpoch)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, fenceKey{}, o))
	stop := context.AfterFunc(session, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

func checkGuard(ctx context.Context) error {
	if o, ok := ctx.Value(fenceKey{}).(Options); ok {
		if err := o.check(false); err != nil {
			return err
		}
	}
	return ctx.Err()
}
