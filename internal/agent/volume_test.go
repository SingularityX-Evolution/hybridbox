package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type volumeRPC func(context.Context, *protocol.VolumeLeaseResponse) error

func (f volumeRPC) Do(ctx context.Context, method, path string, body, out any, idem string) error {
	return f(ctx, out.(*protocol.VolumeLeaseResponse))
}

func TestVolumeRenewal(t *testing.T) {
	for _, mode := range []string{"live", "transient", "forbidden", "conflict", "timeout", "wrong-node"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls := 0
				const ttl = 12 * time.Second
				m := remoteManifest{binding: VolumeBinding{VolumeID: "vol-test", NodeID: "node", SandboxID: "box", InstanceID: "agent", NodeLeaseEpoch: 4, WriterEpoch: 7}, size: 4096, fence: bds.NewLeaseFence(7, ttl)}
				m.control = volumeRPC(func(ctx context.Context, r *protocol.VolumeLeaseResponse) error {
					calls++
					switch mode {
					case "forbidden":
						return &client.Error{Status: http.StatusForbidden}
					case "conflict":
						return &client.Error{Status: http.StatusConflict}
					case "timeout":
						<-ctx.Done()
						return ctx.Err()
					case "transient":
						if calls == 1 {
							return &client.Error{Status: 503}
						}
					}
					r.Volume = protocol.Volume{ID: "vol-test", State: protocol.VolumeAttached, Unsealed: true, SizeBytes: 4096,
						AttachedSandboxID: "box", AttachedNodeID: "node", WriterEpoch: 7, NodeLeaseEpoch: 4}
					if mode == "wrong-node" {
						r.AttachedNodeID = "other"
					}
					// A large clock offset must not extend the local deadline.
					r.ServerTime = time.Now().Add(48 * time.Hour)
					r.LeaseExpiresAt = r.ServerTime.Add(ttl)
					return nil
				})
				done := make(chan struct{})
				go m.renew(ctx, time.Now().Add(ttl), done)
				if mode == "live" || mode == "transient" {
					time.Sleep(2 * ttl)
					synctest.Wait()
					if calls < 2 || m.fence.CheckWrite(7) != nil {
						t.Fatalf("renewal failed after %d calls", calls)
					}
					cancel()
				} else if mode == "timeout" {
					time.Sleep(ttl - time.Millisecond)
					if m.fence.CheckWrite(7) != nil {
						t.Fatal("early expiry")
					}
					time.Sleep(time.Millisecond)
				} else {
					time.Sleep(ttl / 3)
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("controller did not stop")
				}
				if !errors.Is(m.fence.CheckWrite(7), bds.ErrFenced) || m.fence.Renew(7, ttl) == nil {
					t.Fatal("writer revived")
				}
			})
		})
	}
}

func TestVolumeEpochRetirement(t *testing.T) {
	for _, mode := range []string{"clean", "sibling", "failed-seal", "failed-release", "abandon"} {
		t.Run(mode, func(t *testing.T) {
			b := VolumeBinding{VolumeID: "vol-data", NodeID: "node", SandboxID: "sandbox", InstanceID: "agent", NodeLeaseEpoch: 1, WriterEpoch: 2}
			control := volumeRPC(func(ctx context.Context, r *protocol.VolumeLeaseResponse) error {
				r.ServerTime = time.Now()
				r.NewWriter = true
				r.Volume = protocol.Volume{ID: b.VolumeID, AttachedNodeID: b.NodeID, AttachedSandboxID: b.SandboxID, NodeLeaseEpoch: b.NodeLeaseEpoch,
					SizeBytes: 4096, WriterEpoch: b.WriterEpoch, State: protocol.VolumeAttached, Unsealed: true, LeaseExpiresAt: r.ServerTime.Add(15 * time.Second)}
				return nil
			})
			state := t.TempDir()
			parent := filepath.Join(state, "bds", b.VolumeID)
			dir := filepath.Join(parent, "2")
			s, err := openManagedVolume(state, b, func(path string) (*VolumeSession, error) {
				return OpenVolume(t.Context(), volumeReleaseRPC{control, mode == "failed-release"}, b, path, func(m bds.ManifestStore) (bds.ObjectBackend, error) {
					return &bds.ProxyBackend{ManifestStore: m}, nil
				})
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			sibling := filepath.Join(parent, "1")
			if mode == "sibling" {
				if err := os.Mkdir(sibling, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "failed-seal" {
				if err := s.Write(t.Context(), 0, make([]byte, bds.PageSize), true); err != nil {
					t.Fatal(err)
				}
				s.authority.fence.Revoke()
			}
			if mode == "abandon" {
				err = s.Close()
			} else {
				err = s.Hibernate(t.Context())
			}
			if (err != nil) != (mode == "failed-seal" || mode == "failed-release") {
				t.Fatal("unexpected handoff result", err)
			}
			if mode == "clean" || mode == "sibling" {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatal("retired epoch remains", err)
				}
				if mode == "clean" {
					if _, err := os.Stat(parent); !os.IsNotExist(err) {
						t.Fatal("empty volume directory remains", err)
					}
				} else if _, err := os.Stat(sibling); err != nil {
					t.Fatal("lost another epoch", err)
				}
				return
			}
			for _, name := range []string{"witness", "0000000000000000.wal"} {
				info, err := os.Stat(filepath.Join(dir, name))
				if err != nil || !info.Mode().IsRegular() || mode == "failed-seal" && info.Size() == 0 {
					t.Fatal("lost recovery evidence", name, err)
				}
			}
		})
	}
}

type volumePool struct {
	*bds.S3Backend
	closes atomic.Int32
}

func (p *volumePool) CloseIdleConnections() { p.S3Backend.CloseIdleConnections(); p.closes.Add(1) }

func TestVolumeObjectPoolLifetime(t *testing.T) {
	for _, mode := range []string{"claim", "mount", "close", "hibernate", "failed-release", "race"} {
		t.Run(mode, func(t *testing.T) {
			b := VolumeBinding{VolumeID: "vol-test", NodeID: "node", SandboxID: "box", InstanceID: "agent", NodeLeaseEpoch: 1, WriterEpoch: 1}
			pool := new(volumePool)
			control := volumeRPC(func(ctx context.Context, r *protocol.VolumeLeaseResponse) error {
				if pool.closes.Load() != 0 {
					t.Error("pool closed before final call")
				}
				if mode == "claim" {
					return &client.Error{Status: 403}
				}
				r.Volume = protocol.Volume{ID: b.VolumeID, AttachedNodeID: b.NodeID, AttachedSandboxID: b.SandboxID, NodeLeaseEpoch: 1,
					SizeBytes: 4096, WriterEpoch: 1, State: protocol.VolumeAttached, Unsealed: true, LeaseExpiresAt: time.Now().Add(15 * time.Second)}
				r.NewWriter = true
				r.ServerTime = time.Now()
				return nil
			})
			dir := t.TempDir()
			if mode == "mount" {
				dir = filepath.Join(dir, "missing")
			}
			s, err := OpenVolume(t.Context(), volumeReleaseRPC{control, mode == "failed-release"}, b, dir, func(m bds.ManifestStore) (bds.ObjectBackend, error) {
				var err error
				pool.S3Backend, err = bds.NewS3Backend(bds.S3Config{
					Endpoint: "https://objects.example.invalid", Bucket: "data", Region: "auto",
					Credentials: bds.S3Credentials{AccessKey: "test", SecretKey: "test"}, ManifestStore: m,
				})
				return pool, err
			})
			if mode == "claim" || mode == "mount" {
				if err == nil {
					s.Close()
					t.Fatal("open succeeded")
				}
			} else {
				if err != nil || pool.closes.Load() != 0 {
					t.Fatal(err, pool.closes.Load())
				}
				if mode == "hibernate" || mode == "failed-release" {
					err = s.Hibernate(t.Context())
					if (err != nil) != (mode == "failed-release") {
						t.Fatal(err)
					}
				}
				if mode == "race" {
					var wg sync.WaitGroup
					wg.Go(func() { _ = s.Hibernate(t.Context()) })
					wg.Go(func() { _ = s.Close() })
					wg.Wait()
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if pool.closes.Load() != 1 {
				t.Fatalf("pool closed %d times", pool.closes.Load())
			}
		})
	}
}

type volumeReleaseRPC struct {
	volumeRPC
	fail bool
}

func (c volumeReleaseRPC) Do(ctx context.Context, method, path string, body, out any, idem string) error {
	if err := c.volumeRPC.Do(ctx, method, path, body, out, idem); err != nil {
		return err
	}
	if strings.HasSuffix(path, "/release") {
		if c.fail {
			return &client.Error{Status: 409}
		}
		r := out.(*protocol.VolumeLeaseResponse)
		r.State, r.Unsealed, r.AttachedNodeID = protocol.VolumeHibernated, false, ""
	}
	return nil
}

// Retire the writer as soon as control sees stopped progress. The next
// command snapshot can arrive before the terminal result is acknowledged.
type retiringRuntime struct {
	*fakeRuntime
	progress func()
}

func (r retiringRuntime) Stop(ctx context.Context, id string, force bool) (protocol.RuntimeState, error) {
	r.progress()
	return r.fakeRuntime.Stop(ctx, id, force)
}

func (r retiringRuntime) DeleteCompute(ctx context.Context, id string) error {
	r.progress()
	return r.fakeRuntime.DeleteCompute(ctx, id)
}

func TestVolumeProgressReplay(t *testing.T) {
	for _, action := range []string{"delete-compute", "stop", "force-stop"} {
		t.Run(action, func(t *testing.T) {
			a, rt, _, c := fixture(t)
			c.Operation.Action = action
			c.Sandbox.VolumeID, c.Sandbox.VolumeWriterEpoch = "vol-test", 3
			c.Sandbox.Runtime, c.Sandbox.Desired = "linux-firecracker", "stopped"
			if action == "delete-compute" {
				c.Sandbox.Desired = "deleted"
			}
			a.desired.Commands = []protocol.Command{c}
			a.desired.Sandboxes = nil
			rt.state.State = "stopped"
			calls := 0
			a.runtimes[c.Sandbox.Runtime] = retiringRuntime{rt, func() {
				calls++
				progress := result(t, a, c.Operation.ID)
				if progress.State != "running" || progress.Runtime.State != "stopped" || progress.Runtime.Reason != "LifecycleInProgress" {
					t.Fatal(progress)
				}
				a.desired.Commands[0].Sandbox.VolumeWriterEpoch = 0
				if !a.current(c) {
					t.Fatal("retirement cancelled cleanup")
				}
			}}
			for range 2 {
				delete(a.pending, c.Operation.ID)
				if err := a.reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := result(t, a, c.Operation.ID); got.State != "succeeded" {
					t.Fatal(got)
				}
			}
			if calls != 1 {
				t.Fatal("repeated runtime mutation", calls)
			}
			// A crash before deletion can leave only the durable intent.
			rt.state.State = "stopped"
			a.journal.Operations[c.Operation.ID] = savedOperation{Command: c}
			if err := a.reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if result(t, a, c.Operation.ID).State != "succeeded" {
				t.Fatal("intent was stranded")
			}
		})
	}
}

func TestVolumeStartupReservationChanged(t *testing.T) {
	for _, action := range []string{"create", "start"} {
		for _, state := range []string{"", "unknown", "failed", "succeeded"} {
			t.Run(action+"/"+state, func(t *testing.T) {
				a, rt, _, c := fixture(t)
				c.Operation.Action = action
				c.Sandbox.VolumeID, c.Sandbox.VolumeWriterEpoch = "vol-test", 3
				c.Sandbox.Runtime = "linux-firecracker"
				old := savedOperation{Command: c}
				if state != "" {
					old.Result = &protocol.OperationResult{OperationID: c.Operation.ID, State: state, Error: "previous"}
				}
				a.journal.Operations[c.Operation.ID] = old
				a.desired.Commands = []protocol.Command{c}
				a.desired.Commands[0].Sandbox.VolumeWriterEpoch = 0
				a.desired.Sandboxes = nil
				if a.current(c) {
					t.Fatal("stale startup still authorized")
				}
				for range 2 {
					if err := a.reconcile(t.Context()); err != nil {
						t.Fatal(err)
					}
					got := result(t, a, c.Operation.ID)
					if state == "failed" || state == "succeeded" {
						if got.State != state || got.Error != "previous" {
							t.Fatal(got)
						}
					} else if got.State != "failed" || got.Error != "AuthorizationChanged" {
						t.Fatal(got)
					}
				}
				if rt.starts+rt.creates != 0 {
					t.Fatal("cancelled launch ran")
				}
			})
		}
	}
}
