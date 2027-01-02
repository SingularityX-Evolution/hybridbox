package agent

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

// Every subprocess in this test is intercepted, including SSH, the helper
// installation, VZ NBD capability checks and the Seatbelt launch.
type leaseLima struct {
	mu                      sync.Mutex
	interrupt               string
	home, id, state, digest string
	events                  []string
	deleting, proceed       chan struct{}
}

func (f *leaseLima) Run(ctx context.Context, env []string, in []byte, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch name {
	case "/usr/bin/sw_vers":
		return []byte("15.6.1"), nil
	case "ssh-keygen":
		path := args[len(args)-1]
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(path+".pub", []byte("ssh-ed25519 dGVzdA==\n"), 0600)
	case "ssh":
		if len(in) > 0 {
			f.digest = fmt.Sprintf("%x", sha256.Sum256(in))
			return []byte(f.digest + "  /usr/local/bin/sbx-guest-helper\n"), nil
		}
		return []byte(f.id + "\nboot-one\n" + f.digest + "  /usr/local/bin/sbx-guest-helper\n"), nil
	case "/usr/bin/sandbox-exec":
		if slices.Contains(args, "start") {
			f.state = "Running"
		}
		return nil, nil
	}
	if name == "/usr/bin/true" && slices.Equal(args, []string{"--hbx-vz-nbd"}) {
		return []byte("hbx-vz-nbd-v1"), nil
	}
	if name != "/usr/bin/true" || len(args) < 2 || args[0] != "--tty=false" {
		return nil, errors.New("unknown command")
	}
	switch args[1] {
	case "--version":
		return []byte("limactl version 2.2.1"), nil
	case "list":
		if f.state == "" {
			return nil, nil
		}
		return json.Marshal(map[string]string{"name": runtimeutil.ShortID("s", f.id), "status": f.state})
	case "create":
		f.id = filepath.Base(filepath.Dir(args[4]))
		if f.interrupt == "pre" || f.interrupt == "partial" {
			return nil, errors.New("interrupted before attachment")
		}
		path := filepath.Join(f.home, args[3])
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(path, "lima.yaml"), []byte("{}"), 0600); err != nil {
			return nil, err
		}
		f.state = "Stopped"
		return nil, os.WriteFile(filepath.Join(path, "disk"), []byte("system"), 0600)
	case "stop":
		f.events = append(f.events, "stop")
		f.state = "Stopped"
		return nil, nil
	case "delete":
		if f.state != "Stopped" {
			return nil, errors.New("not stopped")
		}
		if f.deleting != nil {
			close(f.deleting)
			select {
			case <-f.proceed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		f.events = append(f.events, "compute")
		f.state = ""
		return nil, os.RemoveAll(filepath.Join(f.home, args[2]))

	}
	return nil, fmt.Errorf("unexpected command: %v", args)
}

func TestLeaseFlow(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("native mac-vz arch")
	}
	for _, mode := range []string{"release", "ttl", "lost-receipt", "foreign", "swap", "pre", "partial"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			h := startE2EHarnessWithQuota(t, "", protocol.QuotaSpec{MaxActiveVCPU: 8})
			root, err := os.MkdirTemp("", "el-")
			check(err)
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			helper := filepath.Join(t.TempDir(), "helper")
			elf := make([]byte, 64)
			copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
			binary.LittleEndian.PutUint16(elf[16:], 2)
			binary.LittleEndian.PutUint16(elf[18:], 183)
			binary.LittleEndian.PutUint32(elf[20:], 1)
			binary.LittleEndian.PutUint16(elf[52:], 64)
			check(os.WriteFile(helper, elf, 0600))
			h.armRecipe.HelperPath = helper
			f := &leaseLima{interrupt: mode, home: filepath.Join(root, "lima")}
			check(runtimeutil.InitRoot(root, "hybridbox/mac-vz/v1"))
			check(os.MkdirAll(f.home, 0700))
			cfg := macvz.Config{StateDir: root, AccountingRoot: f.home, Runner: f, LimaBinary: "/usr/bin/true"}
			cfg.HostCapacity = func(string) (protocol.NodeCapacity, error) {
				return protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 32 << 30}, nil
			}
			rt := macvz.New(cfg)
			t.Cleanup(func() { _ = rt.Close() })
			newAgent := func() *agent {
				a := h.newAgent(t, rt)
				a.cfg.HelperPath = helper
				a.guest = func(protocol.GuestEndpoint) guestAPI { return &fakeGuest{boot: "boot-one"} }
				a.capabilities[0].EphemeralWorkDiskSupported = rt.Probe(ctx).EphemeralWorkDiskSupported
				return a
			}
			a := newAgent()
			check(a.sync(ctx))
			spec := protocol.Sandbox{Name: "sandbox-a", NodeID: h.nodeID, Runtime: "mac-vz", Environment: h.armRecipe, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1},
				NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled}, WorkDiskPolicy: protocol.Ephemeral, LeaseTTLSeconds: 120}
			spec.Environment.HelperPath = ""
			if mode == "ttl" {
				spec.LeaseTTLSeconds = 3
			}
			if mode == "swap" {
				spec.Resources.DiskGiB = 2
			}
			op, err := h.userClient.CreateSandbox(ctx, spec, "create-sandbox-a")
			check(err)
			check(a.sync(ctx))
			if len(a.desired.Commands) != 1 || !a.desired.Commands[0].BypassWarmPool {
				t.Fatal("expected cold boot")
			}
			check(a.reconcile(ctx))
			if mode == "pre" || mode == "partial" {
				// Interrupt without delivering any operation result to control.
				if a.pending[op.ID].State == "succeeded" {
					t.Fatal("create unexpectedly completed")
				}
				partial := filepath.Join(root, "ephemeral-bds", op.WorkDiskID)
				if mode == "partial" {
					check(os.MkdirAll(partial, 0700))
					check(os.WriteFile(filepath.Join(partial, "unowned"), []byte("private"), 0600))
				}
				req := protocol.LeaseRequest{LeaseID: op.LeaseID, ExpectedLeaseEpoch: 1}
				_, err = h.userClient.ReleaseSandboxLease(ctx, op.SandboxID, req)
				check(err)
				a = newAgent()
				check(a.sync(ctx))
				check(a.reconcile(ctx))
				check(a.sync(ctx))
				got, err := h.userClient.SandboxLease(ctx, op.SandboxID)
				check(err)
				if got.TeardownReceipt == nil || !got.TeardownReceipt.ComputeAbsent || got.TeardownReceipt.ProjectQuotaState != "released" || len(f.events) != 0 {
					t.Fatal(got, f.events)
				}
				if mode == "pre" {
					if got.LeasePhase != "released" || !got.TeardownReceipt.NodeReleased() {
						t.Fatal(got)
					}
				} else {
					data, err := os.ReadFile(filepath.Join(partial, "unowned"))
					check(err)
					if got.LeasePhase != "quarantined" || got.AlertCode != "disk_identity_unverified" || string(data) != "private" {
						t.Fatal(got)
					}
				}
				return
			}
			if r := a.pending[op.ID]; r.State != "succeeded" {
				t.Fatal(r)
			}
			check(a.sync(ctx))
			query := func() protocol.Sandbox { b, err := h.userClient.SandboxLease(ctx, op.SandboxID); check(err); return b }
			box := query()
			if box.Observed != "running" || box.WorkDiskState != "allocated" || box.LeaseEpoch != 1 {
				t.Fatal(box)
			}
			disk := filepath.Join(root, "ephemeral-bds", box.WorkDiskID, ".hbx-ephemeral-owner.json")
			system := filepath.Join(f.home, runtimeutil.ShortID("s", box.ID), "disk")
			_, err = os.Stat(system)
			check(err)
			_, err = os.Stat(disk)
			check(err)
			if mode == "foreign" {
				check(os.Rename(disk, disk+".original"))
				check(os.WriteFile(disk, []byte("foreign"), 0600))
			}
			usage := func() protocol.QuotaUsage {
				var q struct {
					Usage protocol.QuotaUsage `json:"usage"`
				}
				check(h.userClient.Do(ctx, "GET", "/v1/quotas?scope_kind=project&scope_id=poc", nil, &q, ""))
				return q.Usage
			}
			before := usage()
			capBefore, err := rt.Capacity(ctx)
			check(err)
			if before.ActiveSandboxes != 1 || before.ReservedSandboxes != 0 || before.CommittedDiskGiB != spec.Resources.DiskGiB {
				t.Fatal(before)
			}
			req := protocol.LeaseRequest{LeaseID: box.LeaseID, ExpectedLeaseEpoch: 1}
			if mode == "release" {
				req.TTLSeconds = 90
				renewed, err := h.userClient.RenewSandboxLease(ctx, box.ID, req)
				check(err)
				req.TTLSeconds = 0
				_, err = h.userClient.ReleaseSandboxLease(ctx, box.ID, req)
				var api *client.Error
				if !errors.As(err, &api) || api.Status != 409 || api.Code != "stale_lease_epoch" {
					t.Fatal(err)
				}
				if query().AccessRevoked || f.state != "Running" || renewed.LeaseEpoch != 2 {
					t.Fatal("stale release revoked")
				}
				req.ExpectedLeaseEpoch = 2
			}
			// Exercise the actual mTLS event watcher before fetching teardown intent.
			watchCtx, stop := context.WithCancel(ctx)
			defer stop()
			done := make(chan struct{})
			syncNow := make(chan struct{}, 1)
			go func() { defer close(done); a.watchRevocationEvents(watchCtx, syncNow) }()
			if mode != "ttl" {
				closing, err := h.userClient.ReleaseSandboxLease(ctx, box.ID, req)
				check(err)
				if !closing.AccessRevoked || closing.LeasePhase != "tearing_down" {
					t.Fatal(closing)
				}
			}
			select {
			case <-syncNow:
			case <-ctx.Done():
				t.Fatal("no revocation event")
			}
			stop()
			<-done
			if a.invalidationEpoch == 0 || !a.desired.Sandboxes[0].AccessRevoked || f.state != "Running" || len(f.events) > 0 {
				t.Fatal("reclamation preceded invalidation")
			}
			f.events = append(f.events, "revoked")
			check(a.sync(ctx))
			if mode == "swap" {
				f.deleting, f.proceed = make(chan struct{}), make(chan struct{})
				reconciled := make(chan error, 1)
				go func() { reconciled <- a.reconcile(ctx) }()
				select {
				case <-f.deleting:
				case err := <-reconciled:
					t.Fatal("disk deletion did not start", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if _, err := rt.Capacity(ctx); !errors.Is(err, macvz.ErrCapacityBusy) {
					t.Fatal("disk deletion outside runtime lock")
				}
				spec.Name = "sandbox-b"
				second, err := h.userClient.CreateSandbox(ctx, spec, "create-sandbox-b")
				check(err)
				var desired protocol.Desired
				check(h.nodeClient.Do(ctx, "GET", "/v1/nodes/self/commands", nil, &desired, ""))
				if len(desired.Commands) != 1 || desired.Commands[0].Sandbox.ID != second.SandboxID {
					t.Fatal(desired.Commands)
				}
				local, err := approvedSandbox(a.cfg, a.recipes, desired.Commands[0].Sandbox)
				check(err)
				created := make(chan error, 1)
				go func() { _, err := rt.Create(ctx, local); created <- err }()
				close(f.proceed)
				check(<-reconciled)
				check(<-created)
			} else {
				check(a.reconcile(ctx))
			}
			if mode == "lost-receipt" {
				// Drop all in-memory observations, keep only the journal and runtime files.
				rt = macvz.New(cfg)
				a = newAgent()
				check(a.sync(ctx))
				if query().LeasePhase != "tearing_down" {
					t.Fatal("missing receipt was accepted")
				}
				a.desired.Sandboxes[0].Observed = "deleted"
				check(a.reconcile(ctx))
			}
			check(a.sync(ctx))
			got := query()
			p := got.TeardownReceipt
			if p == nil || !p.ComputeAbsent || p.ProjectQuotaState != "released" || p.LeaseEpoch != req.ExpectedLeaseEpoch+1 {
				t.Fatal(got, p)
			}
			if _, err := os.Lstat(system); !os.IsNotExist(err) {
				t.Fatal("system disk survived")
			}
			if mode == "foreign" {
				data, err := os.ReadFile(disk)
				check(err)
				if string(data) != "foreign" || got.LeasePhase != "quarantined" || got.WorkDiskState != "quarantine_retained" || got.AlertCode != "disk_inode_mismatch" || p.NodeReleased() || !slices.Equal(f.events, []string{"revoked", "stop", "compute"}) {
					t.Fatal(got, p, f.events)
				}
				return
			}
			wantPhase := protocol.LeaseReleased
			if mode == "ttl" {
				wantPhase = protocol.LeaseExpired
			}
			if got.LeasePhase != wantPhase || got.WorkDiskState != "deleted" || !p.NodeReleased() || !slices.Equal(f.events, []string{"revoked", "stop", "compute"}) {
				t.Fatal(got, p, f.events)
			}
			if _, err := os.Lstat(filepath.Dir(disk)); !os.IsNotExist(err) {
				t.Fatal("workspace survived")
			}
			if mode == "swap" {
				check(a.reconcile(ctx))
				check(a.sync(ctx))
				capAfter, err := rt.Capacity(ctx)
				check(err)
				after := usage()
				if capBefore.CommittedDiskBytes != capAfter.CommittedDiskBytes || capAfter.CommittedDiskBytes < 2<<30 || before != after || capAfter.RunningVMs != 1 || capAfter.ReservedVMs != 0 {
					t.Fatal(capBefore, capAfter, before, after)
				}
				t.Logf("same-node swap committed=%d -> %d project=%+v -> %+v", capBefore.CommittedDiskBytes, capAfter.CommittedDiskBytes, before, after)
			} else if usage() != (protocol.QuotaUsage{}) {
				t.Fatal("quota leaked")
			}
		})
	}
}

func TestLeaseLegacyReportFallback(t *testing.T) {
	original := protocol.Report{
		Capabilities: []protocol.Capability{{Runtime: "mac-vz", EphemeralWorkDiskSupported: true}},
		Status:       &protocol.NodeStatus{EphemeralWorkDiskSupported: true},
		Observations: []protocol.Observation{{TeardownReceipt: &protocol.TeardownReceipt{LeaseID: "example"}}},
	}
	copy := original
	if !stripLeaseCapability(&copy) || stripLeaseCapability(&copy) || !original.Capabilities[0].EphemeralWorkDiskSupported || !original.Status.EphemeralWorkDiskSupported || copy.Observations[0].TeardownReceipt == nil {
		t.Fatal("unsafe legacy retry")
	}
}
