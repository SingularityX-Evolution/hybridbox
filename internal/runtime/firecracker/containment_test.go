package firecracker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// This fixture uses real directory handles, root inode comparison and argv
// checks. Only the kernel's proc/cgroup views and signal delivery are faked.
type jailFixture struct {
	*Helper
	r        fcRecord
	firewall *firewallRunner
	killed   []string
}

func newJailFixture(t *testing.T, members string) *jailFixture {
	t.Helper()
	h, r, fw := panicFixture(t)
	j := &jailFixture{Helper: h, r: r, firewall: fw}
	h.kernel.cgroups = t.TempDir()
	h.kernel.proc = t.TempDir()
	h.kernel.signal = func(proc *os.File) error {
		if _, err := proc.Stat(); err != nil {
			return err
		}
		pid := filepath.Base(proc.Name())
		j.killed = append(j.killed, pid)
		if err := os.WriteFile(filepath.Join(proc.Name(), "status"), []byte("Name:\tvmm\nState:\tZ (zombie)\n"), 0600); err != nil {
			return err
		}
		pids, err := h.groupPIDs(r)
		if err != nil {
			return err
		}
		pids = slices.DeleteFunc(pids, func(s string) bool { return s == pid })
		return os.WriteFile(filepath.Join(h.group(r), "cgroup.procs"), []byte(strings.Join(pids, "\n")), 0600)
	}
	// Regular files do not disappear automatically on rmdir as kernfs
	// controls do. Require verified emptiness before removing the fixture.
	h.kernel.rmdir = func(path string) error {
		if path != h.group(r) {
			t.Fatalf("removed wrong cgroup %s", path)
		}
		b, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
		if err != nil || len(strings.Fields(string(b))) != 0 {
			t.Fatal("removed populated cgroup", err, string(b))
		}
		return os.RemoveAll(path)
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(h.group(r), "cgroup.procs"), []byte(members), 0600); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []string{"41", "42", "43", "77", "78"} {
		dir := filepath.Join(h.kernel.proc, pid)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		root, name := h.root(r), r.Name
		if pid == "77" {
			root = t.TempDir()
		}
		if pid == "78" {
			name += "wrong"
		}
		if err := os.Symlink(root, filepath.Join(dir, "root")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte("firecracker\x00--id\x00"+name+"\x00"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\tvmm\nState:\tS (sleeping)\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fw.tables = "table inet sbx_" + r.Name + "\n"
	if err := os.WriteFile(filepath.Join(h.dir(r.Sandbox.ID), "network.ready"), []byte("inet-v2:"+r.Name+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return j
}

func (j *jailFixture) assertDisconnected(t *testing.T) {
	t.Helper()
	if !slices.Contains(j.firewall.calls, "nft delete table inet sbx_"+j.r.Name) {
		t.Fatal("missing firewall teardown", j.firewall.calls)
	}
	if _, err := os.Stat(filepath.Join(j.dir(j.r.Sandbox.ID), "network.ready")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("network marker survived")
	}
}

func TestPanicUsesAllCgroupMembersDespiteDamagedPIDFile(t *testing.T) {
	for _, hint := range []string{"symlink", "garbage", "1", "77", "78", "41", "missing"} {
		t.Run(hint, func(t *testing.T) {
			j := newJailFixture(t, "42\n41\n42\n")
			path := j.pidPath(j.r)
			switch hint {
			case "symlink":
				target := filepath.Join(t.TempDir(), "foreign")
				if err := os.WriteFile(target, []byte("43"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "missing":
			default:
				if err := os.WriteFile(path, []byte(hint), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if state, err := j.LocalState(context.Background(), j.r.Sandbox.ID); err != nil || state != "running" {
				t.Fatal(state, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if state, err := j.PanicStopLocked(ctx, j.r.Sandbox.ID, false); err != nil || state != "isolated" {
				t.Fatal(state, err)
			}
			if !slices.Equal(j.killed, []string{"42", "41"}) {
				t.Fatal("missed or unverified PID", j.killed)
			}
			j.assertDisconnected(t)
			for _, p := range []string{path, j.group(j.r)} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("stale process metadata", p, err)
				}
			}
			if r, err := j.read(j.r.Sandbox.ID); err != nil || !r.Unclean {
				t.Fatal("missing forced stop record", err)
			}
		})
	}
}

func TestPanicRefusesForeignMembersButContinuesCleanup(t *testing.T) {
	j := newJailFixture(t, "77\n41\n78\n42\n")
	if err := j.retireGroup(t.Context(), j.r); err == nil {
		t.Fatal("retired populated group")
	}
	if _, err := j.PanicStopLocked(context.Background(), j.r.Sandbox.ID, true); !errors.Is(err, errForeignPID) {
		t.Fatal(err)
	}
	if !slices.Equal(j.killed, []string{"41", "42"}) {
		t.Fatal("foreign signal or skipped member", j.killed)
	}
	if pids, err := j.groupPIDs(j.r); err != nil || !slices.Equal(pids, []string{"77", "78"}) {
		t.Fatal("wrong remaining members", pids, err)
	}
	j.assertDisconnected(t)
}

func TestPanicRescansForNewMembersAndIsolatesOnSignalError(t *testing.T) {
	for _, fail := range []bool{false, true} {
		j := newJailFixture(t, "41\n42")
		kill := j.kernel.signal
		j.kernel.signal = func(proc *os.File) error {
			if filepath.Base(proc.Name()) == "41" {
				if fail {
					return errors.New("signal refused")
				}
				if err := os.WriteFile(filepath.Join(j.group(j.r), "cgroup.procs"), []byte("41\n42\n43"), 0600); err != nil {
					return err
				}
			}
			return kill(proc)
		}
		_, err := j.PanicStopLocked(context.Background(), j.r.Sandbox.ID, false)
		if fail {
			if err == nil || !slices.Equal(j.killed, []string{"42"}) {
				t.Fatal(j.killed, err)
			}
		} else if err != nil || !slices.Equal(j.killed, []string{"41", "42", "43"}) {
			t.Fatal(j.killed, err)
		}
		j.assertDisconnected(t)
	}
}

func TestRecycledPIDDoesNotBlockCapacityOrRetirement(t *testing.T) {
	for _, op := range []string{"stop", "delete", "panic", "missing-group"} {
		t.Run(op, func(t *testing.T) {
			j := newJailFixture(t, "")
			if op == "missing-group" {
				if err := j.kernel.rmdir(j.group(j.r)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(j.pidPath(j.r), []byte("77"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if state, err := j.LocalState(ctx, j.r.Sandbox.ID); err != nil || state != "stopped" {
				t.Fatal(state, err)
			}
			if c, err := j.capacity(""); err != nil || c.RunningVMs != 0 {
				t.Fatal("stale PID blocked node admission", c, err)
			}
			var err error
			switch op {
			case "stop":
				_, err = j.stop(ctx, j.r, false)
			case "delete":
				err = j.delete(ctx, j.r)
			default:
				_, err = j.panicStop(ctx, j.r, false)
			}
			if err != nil || len(j.killed) != 0 {
				t.Fatal(j.killed, err)
			}
			for _, p := range []string{j.pidPath(j.r), j.group(j.r)} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("not retired", p, err)
				}
			}
		})
	}
}

type commandFunc func(context.Context, string, ...string) ([]byte, error)

func (f commandFunc) Run(ctx context.Context, _ []string, _ []byte, bin string, args ...string) ([]byte, error) {
	return f(ctx, bin, args...)
}

func TestGracefulFirecrackerStopYieldsToPanic(t *testing.T) {
	for _, stage := range []string{"ssh", "wait"} {
		t.Run(stage, func(t *testing.T) {
			j := newJailFixture(t, "41")
			j.r.Endpoint.Address = "127.0.0.1:2222"
			entered := make(chan struct{})
			j.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
				if bin != "ssh" {
					return nil, errors.New("unexpected command")
				}
				close(entered)
				if stage == "ssh" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			unlock, err := j.LockSandbox(ctx, j.r.Sandbox.ID)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_, err := j.stop(ctx, j.r, false)
				unlock()
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("graceful stop did not start")
			}
			if err := runtimeutil.AtomicWrite(filepath.Join(j.dir(j.r.Sandbox.ID), "panic-stop"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("graceful stop failed to yield")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("panic blocked behind graceful stop")
			}
		})
	}
}

func (j *jailFixture) serveAPI(t *testing.T, handler http.Handler) {
	t.Helper()
	// Use a short alias for the existing state tree on Darwin.
	dir, err := os.MkdirTemp("/tmp", "fc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	alias := filepath.Join(dir, "state")
	if err := os.Symlink(j.Config.StateDir, alias); err != nil {
		t.Fatal(err)
	}
	j.Config.StateDir = alias
	listener, err := net.Listen("unix", filepath.Join(j.root(j.r), "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: checkDriveIDs(handler)}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
}

func (j *jailFixture) bootResources(t *testing.T) {
	t.Helper()
	j.Config.MaxVMs = 2
	j.Config.UID, j.Config.AgentUID, j.Config.GID = os.Getuid(), os.Getuid(), os.Getgid()
	j.reserveDisk = func(f *os.File, size int64) error { return f.Truncate(size) }
	dir := j.dir(j.r.Sandbox.ID)
	j.r.Endpoint.Address = "127.0.0.1:2222"
	j.r.Endpoint.PrivateKeyPath = filepath.Join(dir, "user_key")
	j.r.Endpoint.KnownHostsPath = filepath.Join(dir, "known_hosts")
	for _, key := range []string{"host_key", "host_key.pub", "user_key", "user_key.pub"} {
		if err := os.WriteFile(filepath.Join(dir, key), []byte(key), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"rootfs.ext4", "vmlinux"} {
		if err := os.WriteFile(filepath.Join(j.root(j.r), name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	j.Run = commandFunc(func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		if bin == "mkfs.ext4" || strings.Contains(strings.Join(append([]string{bin}, args...), " "), "nft list table inet ") {
			return nil, nil
		}
		return j.firewall.Run(ctx, nil, nil, bin, args...)
	})
	j.kernel.device = func(string) (string, error) { return "8:0", nil }
	disk, _ := j.Config.rates()
	for _, limit := range append(cgroupLimits(j.r.Sandbox.Resources), "io.max="+disk.ioMax("8:0"), "memory.swap.max=0") {
		k, v, _ := strings.Cut(limit, "=")
		if err := os.WriteFile(filepath.Join(j.group(j.r), k), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailedReentryCleansVMMAndNetwork(t *testing.T) {
	for _, stage := range []string{"running-cgroup", "running-seccomp", "/drives/rootfs", "/actions", "cancel", "post-start-seccomp"} {
		t.Run(stage, func(t *testing.T) {
			j := newJailFixture(t, "41")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			status := "Not started"
			if strings.HasPrefix(stage, "running-") {
				status = "Running"
			}
			j.serveAPI(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "GET" {
					_, _ = w.Write([]byte(`{"state":"` + status + `"}`))
					return
				}
				if req.URL.Path == stage {
					http.Error(w, "injected boot failure", http.StatusBadRequest)
					return
				}
				if stage == "cancel" && req.URL.Path == "/machine-config" {
					cancel()
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			j.bootResources(t)
			if stage == "running-cgroup" {
				if err := os.WriteFile(filepath.Join(j.group(j.r), "memory.swap.max"), []byte("max"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var reservation launchReservation
			defer reservation.release()
			state, err := j.start(ctx, j.r, &reservation)
			if err == nil || state.Ready || state.State != "stopped" || !slices.Equal(j.killed, []string{"41"}) {
				t.Fatal(state, err, j.killed)
			}
			want := map[string]string{
				"running-cgroup":     "memory.swap.max",
				"running-seccomp":    "threads",
				"post-start-seccomp": "threads",
				"cancel":             "context canceled",
				"/drives/rootfs":     "injected boot failure",
				"/actions":           "injected boot failure",
			}[stage]
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("did not reach %s: %v", stage, err)
			}
			j.assertDisconnected(t)
		})
	}
}

func TestSetupNetworkJournalsIncompleteResources(t *testing.T) {
	h, r, fw := panicFixture(t)
	marker := filepath.Join(h.dir(r.Sandbox.ID), "network.ready")
	var stages []string
	h.Run = commandFunc(func(_ context.Context, bin string, args ...string) ([]byte, error) {
		call := strings.Join(append([]string{bin}, args...), " ")
		if strings.HasPrefix(call, "ip netns add ") || call == "nft -f -" {
			data, err := os.ReadFile(marker)
			if err != nil {
				t.Fatal(err)
			}
			stages = append(stages, string(data))
		}
		if strings.HasPrefix(call, "ip addr add ") || strings.HasPrefix(call, "ip netns delete ") {
			return nil, errors.New("interrupted")
		}
		return nil, nil
	})
	if err := h.setupNetwork(context.Background(), r); err == nil {
		t.Fatal("interrupted setup succeeded")
	}
	if !slices.Equal(stages, []string{"pending-ns:" + r.Name + "\n", "pending-inet:" + r.Name + "\n"}) {
		t.Fatal(stages)
	}
	h.Run = fw
	fw.tables = "table inet sbx_" + r.Name + "\n"
	if err := h.teardownNetwork(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fw.calls, "nft delete table inet sbx_"+r.Name) {
		t.Fatal(fw.calls)
	}
	if err := os.WriteFile(marker, []byte("pending-ns:"+r.Name+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fw.calls = nil
	if err := h.teardownNetwork(context.Background(), r); err != nil || len(fw.calls) > 0 {
		t.Fatal("partial namespace claimed a foreign table", err, fw.calls)
	}
}

func TestCanceledFirewallInstallChecksKernelState(t *testing.T) {
	h, r, fw := panicFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.Run = commandFunc(func(run context.Context, bin string, args ...string) ([]byte, error) {
		if bin != "nft" {
			return nil, nil
		}
		if args[0] == "-f" {
			// Netlink committed, but the caller never received the reply.
			fw.tables = "table inet sbx_" + r.Name + "\n"
			cancel()
			return nil, ctx.Err()
		}
		return fw.Run(run, nil, nil, bin, args...)
	})
	if err := h.setupNetwork(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !slices.Contains(fw.calls, "nft delete table inet sbx_"+r.Name) {
		t.Fatal("canceled install leaked table", fw.calls)
	}
}
