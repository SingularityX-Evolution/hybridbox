package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// Lock order across helper processes and the emergency CLI:
// sandbox IDs in lexical order -> disk allocator -> catalog (.lock).
// No catalog reader waits for a sandbox, guest, or disk allocator.
func (h *Helper) LockSandbox(ctx context.Context, id string) (func(), error) {
	if !protocol.ValidID(id) {
		return nil, errors.New("invalid sandbox ID")
	}
	return h.lockFile(ctx, ".sandbox-"+id)
}

// LockCatalog bounds the emergency CLI's wait for the same inventory lock
// used by runtimeutil.Lock. Callers must release it before LockSandbox.
func (h *Helper) LockCatalog(ctx context.Context) (func(), error) {
	return h.lockFile(ctx, ".lock")
}

// Keep lock files outside instances (claim and discard rename/remove those
// directories). Recheck the inode after flock: a previous owner can unlink
// it between open and flock. Crashes leave an unlocked file, safe to reuse.
func (h *Helper) lockFile(ctx context.Context, name string) (func(), error) {
	path := filepath.Join(h.Config.StateDir, name)
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("waiting for %s: %w", name, err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			held, statErr := f.Stat()
			current, pathErr := os.Lstat(path)
			if statErr == nil && pathErr == nil && os.SameFile(held, current) {
				return func() {
					// Keep an existing record's lock reusable even under disk
					// pressure. Absent IDs and retired pool entries leave no file.
					if id, ok := strings.CutPrefix(name, ".sandbox-"); ok {
						if _, err := os.Lstat(h.dir(id)); errors.Is(err, os.ErrNotExist) {
							_ = os.Remove(path)
						}
					}
					_ = f.Close()
				}, nil
			}
			f.Close()
			if statErr != nil {
				return nil, statErr
			}
			if pathErr != nil && !errors.Is(pathErr, os.ErrNotExist) {
				return nil, pathErr
			}
			continue
		}
		f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for %s: %w", name, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (h *Helper) lockSandboxes(ctx context.Context, ids ...string) (func(), error) {
	slices.Sort(ids)
	var held []func()
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	for _, id := range slices.Compact(ids) {
		unlock, err := h.LockSandbox(ctx, id)
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, unlock)
	}
	return release, nil
}

// The directory flock reserves the launch across publication, key generation
// and disk allocation. Neither acquisition nor observation waits for the other.
// A killed helper cannot leave a stale reservation.
type launchReservation struct {
	dir *os.File
}

// Caller holds the catalog lock and has already passed admission.
func (l *launchReservation) acquire(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return err
	}
	l.dir = f
	return nil
}

func (l *launchReservation) release() {
	if l.dir != nil {
		l.dir.Close()
		l.dir = nil
	}
}

func (h *Helper) reserveLaunch(r fcRecord, l *launchReservation) error {
	unlock, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return err
	}
	defer unlock()
	if err = h.admit(r); err != nil {
		return err
	}
	return l.acquire(h.dir(r.Sandbox.ID))
}

func (h *Helper) launchReserved(id string) (bool, error) {
	f, err := os.Open(h.dir(id))
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

// Only disk writers serialize their free-space checks, preallocation and
// shared reflink template construction. Release before networking or boot.
func (h *Helper) allocateDisks(ctx context.Context, r fcRecord) error {
	unlock, err := h.lockFile(ctx, ".disk-allocator")
	if err != nil {
		return err
	}
	defer unlock()

	// Disk space can change while queued. Recheck without charging this
	// launch twice. Release the catalog lock before the first disk write.
	release, err := runtimeutil.Lock(h.Config.StateDir)
	if err != nil {
		return err
	}
	err = h.admit(r)
	release()
	if err != nil {
		return err
	}
	return h.prepareDisks(ctx, r)
}
