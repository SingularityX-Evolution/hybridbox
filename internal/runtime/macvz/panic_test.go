package macvz

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestPanicMarkerCancelsLaunchAndRejectsRestart(t *testing.T) {
	a, runner, s := fixture(t)
	ctx, cancel := a.watchPanic(context.Background(), s.ID)
	defer cancel()
	dir := filepath.Dir(a.recPath(s.ID))
	if err := runtimeutil.AtomicWrite(filepath.Join(dir, "panic-stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("in-progress launch not interrupted")
	}
	if _, err := a.Start(context.Background(), s); err == nil || len(runner.calls) != 0 {
		t.Fatal("restart after panic-stop", err, runner.calls)
	}
}

func TestPanicRefusesMismatchedDiskAndLiveTunnel(t *testing.T) {
	a, runner, s := fixture(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	r := record{Sandbox: s, Dir: filepath.Dir(a.recPath(s.ID)), Name: runtimeutil.ShortID("s", s.ID), Disk: "other", Port: listener.Addr().(*net.TCPAddr).Port}
	if err := a.destroyWorkspace(context.Background(), r); err == nil || len(runner.calls) != 0 {
		t.Fatal("foreign disk accepted", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := a.confirmDisconnected(ctx, r); err == nil {
		t.Fatal("live listener accepted as disconnected")
	}
	if _, err := os.Stat(a.recPath(s.ID)); err == nil {
		t.Fatal("unexpected record mutation")
	}
}

type blockingStopRunner struct {
	entered chan struct{}
}

func (b blockingStopRunner) Run(ctx context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, error) {
	if len(args) != 3 || args[1] != "stop" {
		return nil, errors.New("unexpected command")
	}
	close(b.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestGracefulLimaStopReleasesRuntimeLockForPanic(t *testing.T) {
	a, _, s := fixture(t)
	unlock, err := a.begin()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	r := record{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID), Dir: filepath.Dir(a.recPath(s.ID))}
	if err := a.write(r); err != nil {
		t.Fatal(err)
	}
	runner := blockingStopRunner{entered: make(chan struct{})}
	a.run = runner
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := a.Stop(ctx, s.ID, false); done <- err }()
	select {
	case <-runner.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("stop never entered")
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(r.Dir, "panic-stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("graceful stop blocked panic-stop")
	}
	if _, err := a.Capacity(context.Background()); errors.Is(err, ErrCapacityBusy) {
		t.Fatal("graceful stop leaked lock")
	}
}

type diskCleanupRunner struct {
	*fakeRunner
	work string
}

func (r diskCleanupRunner) Run(ctx context.Context, env []string, input []byte, bin string, args ...string) ([]byte, error) {
	if len(args) == 4 && args[1] == "disk" && args[2] == "delete" && args[3] == filepath.Base(filepath.Dir(r.work)) {
		return nil, os.Remove(r.work)
	}
	return r.fakeRunner.Run(ctx, env, input, bin, args...)
}

func TestPanicChecksHostAgentAndIgnoresRecycledTCPPortForStoppedVM(t *testing.T) {
	for _, kind := range []string{"running-agent", "stale-agent", "absent"} {
		t.Run(kind, func(t *testing.T) {
			a, f, s := fixture(t)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			f.state = "Stopped"
			if kind == "absent" {
				f.state = ""
			}
			r := record{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID), Dir: filepath.Dir(a.recPath(s.ID)), Disk: runtimeutil.ShortID("w", s.WorkDiskID), Port: listener.Addr().(*net.TCPAddr).Port}
			if err := a.write(r); err != nil {
				t.Fatal(err)
			}
			work := filepath.Join(a.home(), "_disks", r.Disk, "datadisk")
			if err := runtimeutil.AtomicWrite(work, []byte("workspace"), 0600); err != nil {
				t.Fatal(err)
			}
			a.run = diskCleanupRunner{f, work}
			if kind != "absent" {
				path := filepath.Join(a.home(), r.Name, "ha.sock")
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				sock, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				defer sock.Close()
				if kind == "stale-agent" {
					sock.SetUnlinkOnClose(false)
					sock.Close()
				}
			}
			state, err := a.PanicStopLocked(context.Background(), s.ID, true)
			if kind == "running-agent" {
				if err == nil || !strings.Contains(err.Error(), "host agent") {
					t.Fatal("active agent accepted", state, err)
				}
				if _, err := os.Stat(work); err != nil {
					t.Fatal("deleted workspace with live host agent", err)
				}
			} else if err != nil || state != "workdisk-destroyed" {
				t.Fatal("stale port blocked cleanup", state, err)
			}
		})
	}
}
