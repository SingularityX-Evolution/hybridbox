package egress

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type drainControl struct {
	grant   protocol.Grant
	entered chan struct{}
	done    chan struct{}
}

func (c *drainControl) Do(ctx context.Context, method, path string, in, out any, idem string) error {
	if c.entered != nil {
		close(c.entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
		}
	}
	g := c.grant
	*out.(*CheckResult) = CheckResult{Grant: g, Sandbox: protocol.Sandbox{
		ID: g.TargetSandboxID, Project: g.Project, Owner: g.Actor, Generation: g.TargetGeneration, NodeID: g.SourceNodeID, Desired: "running",
		NetworkPolicy: &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: g.TargetNodeID},
	}}
	return nil
}
func newDrainDaemon(now *time.Time) (*Daemon, *drainControl) {
	c := &drainControl{grant: protocol.Grant{ID: "grant", Action: "egress", TargetNodeID: "creator", SourceNodeID: "compute", TargetLeaseEpoch: 1, TargetSandboxID: "box", ExpiresAt: time.Now().Add(time.Hour)}}
	d := &Daemon{NodeID: "creator", Control: c}
	d.drain.now = func() time.Time { return *now }
	d.drain.changed()
	return d, c
}
func TestDrainAdmissionAndNaturalIdle(t *testing.T) {
	now := time.Now()
	d, c := newDrainDaemon(&now)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	release, err := d.drain.attach(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if d.DrainIfIdle(30*time.Second) || d.DrainStats().Draining || d.DrainStats().ActiveStreams != 1 {
		t.Fatal("busy daemon cordoned")
	}
	d.StartDrain()
	if _, err = d.admit(t.Context(), c.grant); err == nil {
		t.Fatal("new handshake during drain")
	}
	if _, err = d.drain.attach(t.Context(), b); err == nil {
		t.Fatal("late handoff admitted")
	}
	if _, err = d.admit(ctx, c.grant); err != nil {
		t.Fatal("old stream recheck rejected", err)
	}
	go func() { _, _ = a.Write([]byte("x")) }()
	buf := make([]byte, 1)
	if _, e := io.ReadFull(b, buf); e != nil || buf[0] != 'x' {
		t.Fatal("existing wire interrupted")
	}
	d.CancelDrain()
	release()
	now = now.Add(30*time.Second - time.Nanosecond)
	if d.DrainIfIdle(30 * time.Second) {
		t.Fatal("early admission")
	}
	now = now.Add(time.Nanosecond)
	if !d.DrainIfIdle(30*time.Second) || !d.DrainStats().Draining {
		t.Fatal("idle admission")
	}
}

func TestForceCancelsPendingAndActive(t *testing.T) {
	now := time.Now()
	d, c := newDrainDaemon(&now)
	c.entered, c.done = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := d.admit(t.Context(), c.grant); done <- e }()
	<-c.entered
	now = now.Add(time.Minute)
	if d.DrainStats().PendingHandshakes != 1 || d.DrainIfIdle(30*time.Second) {
		t.Fatal("pending was idle")
	}
	a, b := net.Pipe()
	defer b.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	release, e := d.drain.attach(ctx, a)
	if e != nil {
		t.Fatal(e)
	}
	d.ForceCloseActive()
	if <-done == nil {
		t.Fatal("pending handshake succeeded")
	}
	if _, e = b.Read(make([]byte, 1)); e == nil {
		t.Fatal("wire not closed")
	}
	if d.IdleFor(0) {
		t.Fatal("counted closed but still attached wire as idle")
	}
	release()
	if !d.IdleFor(0) || !d.DrainStats().Draining {
		t.Fatal("did not close")
	}
	d.CancelDrain()
	c.entered = nil
	if _, e = d.admit(t.Context(), c.grant); e != nil {
		t.Fatal("reconnect failed", e)
	}
}

func TestDrainFailClosedClocks(t *testing.T) {
	if HeartbeatInterval != 200*time.Millisecond || NodeTimeout != 650*time.Millisecond || checkTimeout != 400*time.Millisecond ||
		pulseInterval != 80*time.Millisecond || pulseTimeout != 250*time.Millisecond || NodeTimeout+pulseTimeout >= time.Second {
		t.Fatal("creator fail-closed budget changed")
	}
}
