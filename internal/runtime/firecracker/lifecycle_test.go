package firecracker

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestGuestShutdownByArchitecture(t *testing.T) {
	for _, tc := range []struct{ name, arch, expected string }{
		{"amd64", "amd64", "amd64"},
		{"arm64", "arm64", "arm64"},
		{"mixed-amd64", " AmD64 ", "amd64"},
		{"mixed-arm64", " ARM64 ", "arm64"},
		{"missing", "", runtime.GOARCH},
		{"whitespace", "   ", runtime.GOARCH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJailFixture(t, "41")
			j.r.Sandbox.Environment.Arch = tc.arch
			j.r.Endpoint.Address = "127.0.0.1:2222"
			args := j.bootCalls(j.r)[1].body["boot_args"].(string)
			want := "sync && sudo systemctl reboot --no-block"
			if tc.expected == "arm64" {
				want = "sync && sudo systemctl poweroff --no-block"
				if !strings.Contains(args, "console=ttyAMA0") || strings.Contains(args, "reboot=k") || strings.Contains(args, "pci=off") {
					t.Fatal(args)
				}
			} else if !strings.Contains(args, "console=ttyS0 reboot=k panic=1 pci=off") {
				t.Fatal(args)
			}
			var commands []string
			j.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
				if bin != "ssh" {
					return j.firewall.Run(ctx, nil, nil, bin, args...)
				}
				commands = append(commands, args[len(args)-1])
				if err := os.WriteFile(filepath.Join(j.group(j.r), "cgroup.procs"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("sshd stopped during reboot")
			})
			for range 2 {
				state, err := j.stop(t.Context(), j.r, false)
				if err != nil || state.State != "stopped" || state.Unclean {
					t.Fatal(state, err)
				}
			}
			if !slices.Equal(commands, []string{want}) || len(j.killed) > 0 {
				t.Fatal(commands, j.killed)
			}
			j.assertDisconnected(t)
		})
	}
}

func TestGraceTimeoutContainsAndPersists(t *testing.T) {
	for _, hang := range []bool{false, true} {
		j := newJailFixture(t, "41")
		j.r.Endpoint.Address = "127.0.0.1:2222"
		j.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			if bin != "ssh" {
				return j.firewall.Run(ctx, nil, nil, bin, args...)
			}
			if hang {
				<-ctx.Done()
			}
			return nil, ctx.Err()
		})
		state, err := j.gracefulStop(t.Context(), j.r, 25*time.Millisecond)
		if err != nil || state.State != "stopped" || !state.Unclean || !slices.Equal(j.killed, []string{"41"}) {
			t.Fatal(state, err, j.killed)
		}
		j.assertDisconnected(t)
		if _, err = os.Stat(j.group(j.r)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		record, err := j.read(j.r.Sandbox.ID)
		if err != nil || !record.Unclean || record.Deleted {
			t.Fatal(record, err)
		}
	}
}

func TestSlowGuestDoesNotBlockOtherSandboxes(t *testing.T) {
	for _, action := range []string{"stop", "inspect"} {
		t.Run(action, func(t *testing.T) {
			j := newJailFixture(t, "41")
			j.serveAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"state":"Running"}`)) }))
			j.r.Endpoint.Address = "127.0.0.1:2222"
			if err := j.save(j.r); err != nil {
				t.Fatal(err)
			}
			other := j.r
			other.Sandbox.ID = "other"
			other.Sandbox.WorkDiskID = "other-work"
			other.Name = runtimeutil.ShortID("s", other.Sandbox.ID)
			if err := j.save(other); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			j.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
				if bin != "ssh" {
					return j.firewall.Run(ctx, nil, nil, bin, args...)
				}
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if action == "stop" {
					return nil, os.WriteFile(filepath.Join(j.group(j.r), "cgroup.procs"), nil, 0600)
				}
				return []byte(j.r.Sandbox.ID + " boot"), nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			id := j.r.Sandbox.ID
			done := make(chan Response, 1)
			go func() { done <- j.dispatch(ctx, Request{ID: id, Action: action}) }()
			select {
			case <-entered:
			case result := <-done:
				t.Fatal(result)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			// Both independent calls must finish while SSH is still gated.
			start := time.Now()
			fast := make(chan Response, 2)
			go func() { fast <- j.dispatch(ctx, Request{Action: "capacity"}) }()
			go func() { fast <- j.dispatch(ctx, Request{Action: "inspect", ID: other.Sandbox.ID}) }()
			timer := time.NewTimer(400 * time.Millisecond)
			defer timer.Stop()
			var capacity, inspected bool
			for range 2 {
				select {
				case result := <-fast:
					if result.Error != "" {
						t.Fatal(result.Error)
					}
					capacity = capacity || result.Capacity.RunningVMs == 1
					inspected = inspected || result.State.ID == other.Sandbox.ID && result.State.State == "stopped"
				case <-timer.C:
					t.Fatal("unrelated operation blocked by guest SSH")
				}
			}
			if !capacity || !inspected {
				t.Fatal(capacity, inspected)
			}
			t.Logf("capacity + other inspect during %s: %v", action, time.Since(start))
			for _, op := range []string{"start", "stop", "delete", "claim-blank"} {
				short, finish := context.WithTimeout(ctx, 40*time.Millisecond)
				q := Request{Action: op, ID: id, Sandbox: j.r.Sandbox, HelperSHA256: strings.Repeat("b", 64), Force: true}
				if op == "claim-blank" {
					q.ID = "another-blank"
				}
				result := j.dispatch(short, q)
				finish()
				if !strings.Contains(result.Error, "context deadline exceeded") {
					t.Fatalf("%s entered: %+v", op, result)
				}
			}
			short, finish := context.WithTimeout(ctx, 40*time.Millisecond)
			if unlock, err := j.LockSandbox(short, id); !errors.Is(err, context.DeadlineExceeded) {
				if unlock != nil {
					unlock()
				}
				t.Fatal("emergency lock was not exclusive", err)
			}
			finish()
			close(release)
			result := <-done
			if result.Error != "" || action == "stop" && result.State.State != "stopped" || action == "inspect" && !result.State.Ready {
				t.Fatal(result)
			}
			if action == "stop" {
				for range 2 {
					if result = j.dispatch(ctx, Request{ID: id, Action: "delete"}); result.Error != "" {
						t.Fatal(result.Error)
					}
				}
				r, err := j.read(id)
				if err != nil || !r.Deleted || r.Unclean {
					t.Fatal(r, err)
				}
			}
		})
	}
}

func TestLaunchReservationFencesConcurrentAdmission(t *testing.T) {
	j := newJailFixture(t, "")
	j.Config.MaxVMs = 1
	var lease launchReservation
	err := j.reserveLaunch(j.r, &lease)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	c, err := j.capacity("")
	if err != nil || c.ReservedVMs != 1 || c.RunningVMs != 0 || c.ReservedVCPU != j.r.Sandbox.Resources.VCPU || c.ReservedMemoryMiB != j.r.Sandbox.Resources.MemoryMiB {
		t.Fatal(c, err)
	}
	other := j.r
	other.Sandbox.ID = "other"
	if err = j.reserveLaunch(other, &launchReservation{}); err == nil || !strings.Contains(err.Error(), "budget reached") {
		t.Fatal(err)
	}
	lease.release()
	if c, err = j.capacity(""); err != nil || c.ReservedVMs != 0 {
		t.Fatal(c, err)
	}
}

func TestRetireGroupRetriesOnlyVerifiedEmptyBusy(t *testing.T) {
	for _, mode := range []string{"transient", "permanent", "permission", "populated", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			j := newJailFixture(t, "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			remove := j.kernel.rmdir
			calls := 0
			j.kernel.rmdir = func(path string) error {
				calls++
				switch mode {
				case "transient":
					if calls == 3 {
						return remove(path)
					}
				case "permission":
					return syscall.EPERM
				case "populated":
					if err := os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte("77"), 0600); err != nil {
						t.Fatal(err)
					}
				case "canceled":
					cancel()
				}
				return &os.PathError{Op: "rmdir", Path: path, Err: syscall.EBUSY}
			}
			start := time.Now()
			err := j.retireGroup(ctx, j.r)
			elapsed := time.Since(start)
			switch mode {
			case "transient":
				if err != nil || calls != 3 {
					t.Fatal(err, calls)
				}
			case "permanent":
				if !errors.Is(err, syscall.EBUSY) || calls != 13 || elapsed > 2*time.Second {
					t.Fatal(err, calls, elapsed)
				}
			case "permission":
				if !errors.Is(err, syscall.EPERM) || calls != 1 {
					t.Fatal(err, calls)
				}
			case "populated":
				if err == nil || !strings.Contains(err.Error(), "populated") || calls != 1 {
					t.Fatal(err, calls)
				}
			case "canceled":
				if !errors.Is(err, context.Canceled) || calls != 1 {
					t.Fatal(err, calls)
				}
			}
		})
	}
}

func TestCapacityDuringDiskPreparation(t *testing.T) {
	j := newJailFixture(t, "")
	j.bootResources(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	j.reserveDisk = func(f *os.File, size int64) error {
		if filepath.Base(f.Name()) == "rootfs.ext4" {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return f.Truncate(size)
	}
	done := make(chan error, 1)
	go func() {
		var reservation launchReservation
		err := j.reserveLaunch(j.r, &reservation)
		if err == nil {
			err = j.allocateDisks(ctx, j.r)
		}
		reservation.release()
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	fast := make(chan Response, 1)
	go func() { fast <- j.dispatch(ctx, Request{Action: "capacity"}) }()
	select {
	case result := <-fast:
		if result.Error != "" || result.Capacity.ReservedVMs != 1 || result.Capacity.ReservedDiskBytes != runtimeutil.GiB {
			t.Fatal(result)
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatal("capacity blocked during disk allocation")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c, err := j.capacity(""); err != nil || c.ReservedVMs != 0 || c.CommittedDiskBytes != runtimeutil.GiB {
		t.Fatal(c, err)
	}
}
