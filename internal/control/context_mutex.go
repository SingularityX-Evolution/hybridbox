package control

import (
	"context"
	"sync"

	"golang.org/x/sync/semaphore"
)

// contextMutex is a zero-value ready mutex shared by business operations and
// health's cancellable local checks. Capacity one makes every waiter equal;
// semaphore queues them in order, so health cannot starve outside the queue.
// Like sync.Mutex, it must not be copied after first use.
type contextMutex struct {
	once sync.Once
	sem  *semaphore.Weighted
}

func (m *contextMutex) Lock() {
	// Background cannot be cancelled, so acquisition cannot fail.
	_ = m.LockContext(context.Background())
}

func (m *contextMutex) LockContext(ctx context.Context) error {
	m.once.Do(func() { m.sem = semaphore.NewWeighted(1) })
	return m.sem.Acquire(ctx, 1)
}

func (m *contextMutex) Unlock() { m.sem.Release(1) }
