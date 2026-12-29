//go:build darwin || linux

package sbd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestFlockRetry(t *testing.T) {
	for _, last := range []error{nil, syscall.EWOULDBLOCK, syscall.EBADF} {
		calls := 0
		err := flockRetry(func() error {
			calls++
			switch calls {
			case 1, 2:
				return syscall.EINTR
			case 3:
				return fmt.Errorf("interrupted: %w", syscall.EINTR)
			case 4:
				return last
			default:
				t.Fatal("retried a terminal result")
				return nil
			}
		})
		if calls != 4 || err != last {
			t.Fatalf("calls=%d got %v, want %v", calls, err, last)
		}
	}
}

func TestDirectoryLockContention(t *testing.T) {
	dir := t.TempDir()
	held, err := lockDirectory(dir, true)
	must(t, err)
	defer held.Close()
	if other, err := lockDirectory(dir, true); !errors.Is(err, syscall.EWOULDBLOCK) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("nonblocking contender: %v", err)
	}

	// Deliver a harmless signal to this test process only. The retry test
	// above covers EINTR even on kernels that restart the syscall.
	notifications := make(chan os.Signal, 1)
	signal.Notify(notifications, syscall.SIGWINCH)
	defer signal.Stop(notifications)
	self, err := os.FindProcess(os.Getpid())
	must(t, err)
	defer self.Release()

	const workers, rounds = 8, 16
	ready := make(chan struct{}, workers)
	var group sync.WaitGroup
	var active, total atomic.Int32
	for range workers {
		group.Go(func() {
			ready <- struct{}{}
			for range rounds {
				lock, err := lockDirectory(dir, false)
				if err != nil {
					t.Error(err)
					return
				}
				if active.Add(1) != 1 {
					t.Error("overlapping exclusive locks")
				}
				runtime.Gosched()
				total.Add(1)
				active.Add(-1)
				if err := lock.Close(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for range workers {
		<-ready
	}
	must(t, self.Signal(syscall.SIGWINCH))
	select {
	case <-notifications:
	case <-time.After(5 * time.Second):
		t.Error("signal was not observed")
	}
	if total.Load() != 0 {
		t.Error("directory lock was bypassed")
	}
	must(t, held.Close())
	for range workers {
		must(t, self.Signal(syscall.SIGWINCH))
		runtime.Gosched()
	}
	group.Wait()
	if total.Load() != workers*rounds {
		t.Fatalf("acquisitions: %d", total.Load())
	}
}

func TestAvailableBytes(t *testing.T) {
	for _, tc := range []struct {
		blocks, unit int64
		want         uint64
	}{
		{-1, 4096, 0}, {0, 4096, 0}, {10, -1, 0}, {10, 0, 0},
		{3, 4096, 12288}, {1 << 52, 4096, ^uint64(0)},
		{1<<52 - 1, 4096, ^uint64(0) - 4095},
		{4, blockUnit(4096, 65536), 16384},
		{4, blockUnit(0, 65536), 262144},
		{4, blockUnit(-1, 65536), 262144},
	} {
		if got := availableBytes(tc.blocks, tc.unit); got != tc.want {
			t.Errorf("availableBytes(%d, %d) = %d, want %d", tc.blocks, tc.unit, got, tc.want)
		}
	}
}
