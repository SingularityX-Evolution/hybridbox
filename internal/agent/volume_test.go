package agent

import (
	"context"
	"errors"
	"net/http"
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
