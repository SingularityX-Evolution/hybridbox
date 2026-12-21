package control

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestContextMutexCancelledWaiterDoesNotRetainTurn(t *testing.T) {
	for i := 0; i < 100; i++ {
		var mu contextMutex
		mu.Lock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			err := mu.LockContext(ctx)
			if err == nil {
				mu.Unlock()
			}
			done <- err
		}()
		// Exercise cancellation racing with acquisition as well as cancellation
		// completed before release. Neither case may retain or double-release it.
		if i%2 == 0 {
			cancel()
			mu.Unlock()
		} else {
			mu.Unlock()
			cancel()
		}
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		err := mu.LockContext(ctx)
		stop()
		if err != nil {
			t.Fatal("cancelled waiter retained mutex", err)
		}
		mu.Unlock()
	}
}

func TestContextMutexSerializesBusinessAndHealthCallers(t *testing.T) {
	var mu contextMutex
	var callers sync.WaitGroup
	var active atomic.Int32
	completed := 0 // Deliberately protected only by the mutex under test.
	for i := 0; i < 16; i++ {
		callers.Add(1)
		go func(health bool) {
			defer callers.Done()
			for j := 0; j < 20; j++ {
				if health {
					if err := mu.LockContext(context.Background()); err != nil {
						t.Error(err)
						return
					}
				} else {
					mu.Lock()
				}
				if active.Add(1) != 1 {
					t.Error("overlapping critical sections")
				}
				runtime.Gosched()
				completed++
				active.Add(-1)
				mu.Unlock()
			}
		}(i%2 == 0)
	}
	callers.Wait()
	if completed != 16*20 {
		t.Fatalf("completed %d operations", completed)
	}
}
