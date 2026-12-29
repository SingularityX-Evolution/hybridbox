package agent

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestCreatorSetupTimer(t *testing.T) {
	for _, mode := range []string{"established", "late", "grant", "caller"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, stop := context.WithCancel(t.Context())
				defer stop()
				expires := time.Now().Add(time.Minute)
				if mode == "grant" {
					expires = time.Now().Add(2 * time.Second)
				}
				if mode == "caller" {
					time.AfterFunc(time.Second, stop)
				}
				a, b := net.Pipe()
				defer b.Close()
				start := time.Now()
				ctx, cancel, c, err := egress.ConnectCreator(parent, expires, func(ctx context.Context) (net.Conn, error) {
					if mode != "established" {
						<-ctx.Done()
					}
					return a, nil // deliberately ignore cancellation
				})
				if mode == "established" {
					if err != nil {
						t.Fatal(err)
					}
					defer cancel()
					defer c.Close()
					time.Sleep(13 * time.Second)
					if ctx.Err() != nil {
						t.Fatal("setup timer survived success")
					}
					return
				}
				want := map[string]time.Duration{"late": 4 * time.Second, "grant": 2 * time.Second, "caller": time.Second}[mode]
				if err == nil || c != nil || time.Since(start) != want {
					t.Fatal("wrong cancellation boundary")
				}
				if _, e := b.Read(make([]byte, 1)); e == nil {
					t.Fatal("late success retained")
				}
			})
		})
	}
}

func TestBrokenCreatorHandleRetiresAfterLastStream(t *testing.T) {
	peer := transport.NewClient("")
	defer peer.Close()
	d := &creatorDialer{client: peer, epoch: 7, users: 2}
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	guarded := &creatorConn{Conn: a, cancel: cancel, release: func(broken bool) { d.release(peer, broken) }}
	b.Close()
	if _, err := guarded.Write([]byte{1}); err == nil {
		t.Fatal("reset write succeeded")
	}
	guarded.Close()
	if ctx.Err() == nil || d.client != peer || d.users != 1 || !d.stale {
		t.Fatal("broken stream invalidated a sibling")
	}
	d.release(peer, false)
	if d.client != nil || d.peer("old", 6) != nil {
		t.Fatal("stale client or older epoch accepted")
	}
}
