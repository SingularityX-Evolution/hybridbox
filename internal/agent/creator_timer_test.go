package agent

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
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
				ctx, cancel, c, err := connectCreator(parent, expires, func(ctx context.Context) (net.Conn, error) {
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
				want := map[string]time.Duration{"late": 12 * time.Second, "grant": 2 * time.Second, "caller": time.Second}[mode]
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
