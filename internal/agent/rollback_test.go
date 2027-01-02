package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

type rollbackPeer struct {
	fault, root string
	calls       int
}

func (p *rollbackPeer) Do(_ context.Context, method, path string, in, out any, _ string) error {
	p.calls++
	q := in.(protocol.RollbackRequest)
	if q.RuntimeSnapshot == "" || method != "POST" || (p.calls == 2) != (q.Snapshot != "") || !strings.HasSuffix(path, []string{"", "preflight", "verify"}[p.calls]) {
		return errors.New("wrong binding")
	}
	r := out.(*protocol.RollbackReport)
	r.Blockers = []protocol.RollbackBlock{}
	r.Nodes, r.Epoch, r.Frozen, r.Verified, r.Snapshot = 1, 1, true, p.calls == 2, strings.Repeat("a", 64)
	if p.calls == 2 {
		switch p.fault {
		case "offline":
			return errors.New("peer down")
		case "missing":
			r.Blockers = nil
		case "count":
			r.BlockingCount = 1
		case "epoch":
			r.Epoch++
		case "old":
			*r = protocol.RollbackReport{}
		case "changed":
			r.Snapshot = strings.Repeat("b", 64)
		case "mutation":
			return os.Mkdir(filepath.Join(p.root, "lima", "_disks", "late"), 0700)
		}
	}
	return nil
}

type emptyInventory struct{}

func (emptyInventory) Run(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, error) {
	if args[1] != "disk" && args[1] != "list" {
		panic("mutation")
	}
	if args[1] == "list" {
		return nil, nil
	}
	return []byte("[]"), nil
}

func TestRollbackAgentMove(t *testing.T) {
	for _, fault := range []string{"clean", "offline", "old", "changed", "mutation", "missing", "count", "epoch"} {
		t.Run(fault, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "mac")
			if err := runtimeutil.InitRoot(root, "hybridbox/mac-vz/v1"); err != nil {
				t.Fatal(err)
			}
			unlock, err := runtimeutil.Lock(root)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			for _, p := range []string{"instances", "lima/_disks"} {
				if err = os.MkdirAll(filepath.Join(root, p), 0700); err != nil {
					t.Fatal(err)
				}
			}
			rt := macvz.New(macvz.Config{StateDir: root, Runner: emptyInventory{}})
			peer := &rollbackPeer{fault: fault, root: root}
			moved := false
			err = guardedMove(t.Context(), rt, peer, func() error { moved = true; return nil })
			if moved != (fault == "clean") || (err == nil) != moved || peer.calls != 2 {
				t.Fatal(err, moved, peer.calls)
			}
		})
	}
}

func TestRollbackAgentSupervisedRelease(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native mac-vz supervision")
	}
	for _, fault := range []string{"clean", "old", "mutation", "conflict"} {
		t.Run(fault, func(t *testing.T) {
			a, _, now := drainFixture(t)
			root := filepath.Join(a.cfg.RuntimeStateDir, "mac")
			if err := runtimeutil.InitRoot(root, "hybridbox/mac-vz/v1"); err != nil {
				t.Fatal(err)
			}
			unlock, err := runtimeutil.Lock(root)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			for _, p := range []string{"instances", "lima/_disks"} {
				if err := os.MkdirAll(filepath.Join(root, p), 0700); err != nil {
					t.Fatal(err)
				}
			}
			rt := macvz.New(macvz.Config{StateDir: root, Runner: emptyInventory{}, HostCapacity: func(string) (protocol.NodeCapacity, error) {
				return protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 64 << 30}, nil
			}})
			a.runtimes[nativeRuntime()] = rt
			a.capabilities = []protocol.Capability{{Runtime: "mac-vz", Available: true, EphemeralWorkDiskSupported: true, NetworkIsolation: true, Topology: &protocol.NodeCapabilities{}}}
			limits := protocol.DefaultNodeLimits()
			a.cfg.Limits = &limits
			a.lease.Epoch = 1
			a.lease.ExpiresAt = now.Add(30 * time.Second)
			a.desired.LeaseEpoch = 1
			a.drain.since = now.Add(-idleWindow)
			if !a.freezeIfIdle(now) {
				t.Fatal("drain was not idle")
			}
			a.watch.cycle = upgrader.AgentCycle{Binding: protocol.Handover{Project: "poc", NodeID: "node-test", InstanceID: "agent-new", AttemptID: "attempt", LeaseEpoch: 1}, CommandsEpoch: 1, EventsSynced: true,
				Receipt: protocol.ReportReceipt{NodeID: "node-test", InstanceID: "agent-new", Accepted: true, ServerTime: now, LeaseEpoch: 1, LeaseExpiresAt: a.lease.ExpiresAt}}
			var emitted bool
			a.cfg.Supervisor.Emit = func(_ upgrader.AgentCycle, drained, released bool) error { emitted = drained && released; return nil }
			var preflights, releases atomic.Int32
			snapshot := strings.Repeat("c", 64)
			a.control = sshConfirmControl(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/self/ephemeral-rollback/preflight":
					preflights.Add(1)
					var req protocol.RollbackRequest
					if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.RuntimeSnapshot) != 64 {
						t.Error("missing local digest")
					}
					if fault == "mutation" {
						if err := os.Mkdir(filepath.Join(root, "lima", "_disks", "late"), 0700); err != nil {
							t.Error(err)
						}
					}
					if fault == "old" {
						_, _ = w.Write([]byte("{}"))
						return
					}
					_ = json.NewEncoder(w).Encode(protocol.RollbackReport{Frozen: true, Epoch: 1, Nodes: 1, Snapshot: snapshot, Blockers: []protocol.RollbackBlock{}})
				case "/v1/nodes/self/lease/release":
					releases.Add(1)
					var req protocol.PlannedRelease
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.Snapshot != snapshot || len(req.RuntimeSnapshot) != 64 {
						t.Error("missing release binding")
					}
					lock, err := os.Open(filepath.Join(root, ".lock"))
					if err != nil {
						t.Error(err)
						return
					}
					defer lock.Close()
					if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
						t.Error("release ran outside mac lock")
					}
					if fault == "conflict" {
						w.WriteHeader(409)
						_ = json.NewEncoder(w).Encode(protocol.APIError{Code: "rollback_blocked"})
						return
					}
					_ = json.NewEncoder(w).Encode(req)
				default:
					t.Error("unexpected request", r.URL.Path)
					w.WriteHeader(404)
				}
			})
			stop, err := a.watchCommand(t.Context(), WatchCommand{Action: "release", Attempt: "attempt"})
			want := fault == "clean"
			var calls int32
			if want || fault == "conflict" {
				calls = 1
			}
			if err != nil || stop != want || emitted != want || preflights.Load() != 1 || releases.Load() != calls || !want && a.drain.releasing {
				t.Fatal(err, stop, emitted, preflights.Load(), releases.Load(), a.drain.releasing)
			}
		})
	}
}

func TestRollbackAgentStorageConflict(t *testing.T) {
	a, _, _, cmd := fixture(t)
	b := cmd.Sandbox
	b.WorkDiskPolicy = protocol.Ephemeral
	b.Mounts = []protocol.Mount{{Dataset: "external", Target: "/data/share"}}
	if _, err := a.storageCredentials(t.Context(), b, protocol.StorageProfile{}); err == nil {
		t.Fatal("managed credentials accepted")
	}
	if result, err := a.ready(t.Context(), b, protocol.RuntimeState{Ready: true}, nil); err == nil || result.Ready {
		t.Fatal("mounted lease accepted")
	}
}
