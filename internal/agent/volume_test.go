package agent

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/sbd"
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
				m := remoteManifest{binding: VolumeBinding{VolumeID: "vol-test", NodeID: "node", SandboxID: "box", InstanceID: "agent", NodeLeaseEpoch: 4, WriterEpoch: 7}, size: 4096, fence: sbd.NewLeaseFence(7, ttl)}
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
				if !errors.Is(m.fence.CheckWrite(7), sbd.ErrFenced) || m.fence.Renew(7, ttl) == nil {
					t.Fatal("writer revived")
				}
			})
		})
	}
}
