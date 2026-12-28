package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

const childNonce = "HBX_DAEMON_WATCH_NONCE"

type daemonBeat struct {
	Identity upgrader.Identity
	Sequence uint64
	At       upgrader.Stamp
	Drained  bool
}

func runningDigest() (string, error) {
	path, e := os.Executable()
	if e != nil {
		return "", e
	}
	if runtime.GOOS == "linux" {
		path = "/proc/self/exe"
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Parent and child share private pipes, never a listener, polling status
// file or launch arguments carrying upstream credentials. EOF fences orphans.
func connectSupervisor(ctx context.Context, cancel context.CancelFunc, d *egress.Daemon, nonce string, in io.Reader, out io.Writer) error {
	digest, e := runningDigest()
	if e != nil {
		return e
	}
	d.Ready = nil
	d.StartDrain()
	const (
		accepting int32 = iota
		idleOnly
		forced
	)
	var drain atomic.Int32
	go func() {
		defer cancel()
		scan := bufio.NewScanner(in)
		for scan.Scan() {
			switch scan.Text() {
			case "open":
				drain.Store(accepting)
				d.CancelDrain()
			case "idle":
				drain.Store(idleOnly)
			case "force":
				d.ForceCloseActive()
				drain.Store(forced)
			default:
				return
			}
		}
	}()
	receipts := make(chan daemonBeat, 4)
	go func() {
		enc := json.NewEncoder(out)
		for {
			select {
			case <-ctx.Done():
				return
			case beat := <-receipts:
				if enc.Encode(beat) != nil {
					cancel()
					return
				}
			}
		}
	}()
	var seq uint64
	d.Accepted = func(instance string) {
		stamp, err := upgrader.SystemClock()
		if err != nil {
			cancel()
			return
		}
		seq++
		var drained bool
		switch drain.Load() {
		case idleOnly:
			drained = d.DrainIfIdle(30 * time.Second)
		case forced:
			drained = d.IdleFor(0)
		}
		beat := daemonBeat{upgrader.Identity{PID: os.Getpid(), Start: nonce, Instance: instance, Digest: digest}, seq, stamp, drained}
		select {
		case receipts <- beat:
		default:
			cancel()
		}
	}
	return nil
}

type daemonChild struct {
	proc *os.Process
	// Only a fenced trial process is eligible for forced termination.
	trial     bool
	stopGrace time.Duration
	nonce     string
	commands  io.WriteCloser
	beats     chan daemonBeat
	done      chan struct{}
}

func launchDaemon(path string, args []string, digest string) (*daemonChild, error) {
	c := &daemonChild{nonce: rand.Text(), stopGrace: 5 * time.Second, beats: make(chan daemonBeat, 4), done: make(chan struct{})}
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), childNonce+"="+c.nonce)
	input, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	// The scanner, not cmd.Wait, owns the read end.
	pr, pw, e := os.Pipe()
	if e != nil {
		input.Close()
		return nil, e
	}
	cmd.Stdout = pw
	e = cmd.Start()
	_ = pw.Close()
	if e != nil {
		input.Close()
		pr.Close()
		return nil, e
	}
	c.proc, c.commands = cmd.Process, input
	go func() { _ = cmd.Wait(); close(c.done) }()
	go func() {
		defer close(c.beats)
		defer pr.Close()
		scan := bufio.NewScanner(pr)
		for scan.Scan() {
			var b daemonBeat
			if json.Unmarshal(scan.Bytes(), &b) != nil || b.Identity.PID != c.proc.Pid || b.Identity.Start != c.nonce || b.Identity.Instance == "" || b.Identity.Digest != digest {
				return
			}
			select {
			case c.beats <- b:
			case <-c.done:
				return
			}
		}
	}()
	return c, nil
}

func (c *daemonChild) alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}
func (c *daemonChild) send(s string) error {
	_, e := io.WriteString(c.commands, s+"\n")
	return e
}
func (c *daemonChild) stop() error {
	if c == nil {
		return nil
	}
	_ = c.commands.Close()
	select {
	case <-c.done:
		return nil
	case <-time.After(c.stopGrace):
		return upgrader.ErrRecovery
	}
}

// Closing stdin is sufficient for normal shutdown. A failed trial may
// never have reached its command loop. Reap that specific owned process
// before moving its executable, including on a cancelled supervisor.
func (c *daemonChild) stopOrKill() error {
	if e := c.stop(); e == nil || !c.trial {
		return e
	}
	if e := c.proc.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
		return e
	}
	<-c.done
	return nil
}

func waitForSessionExpiry(ctx context.Context) error {
	// The server rejects a different instance while the previous creator
	// heartbeat is live. Never compete for the same peer or relax NodeTimeout.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(egress.NodeTimeout + egress.HeartbeatInterval):
		return nil
	}
}

type supervisor struct {
	s     *upgrader.StateStore
	args  []string
	child *daemonChild
}

func (w *supervisor) start(ctx context.Context, want string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	digest, e := w.s.Digest()
	if e != nil || digest != want {
		return upgrader.ErrRecovery
	}
	w.child, e = launchDaemon(w.s.Path(), w.args, want)
	return e
}

// The monitoring process owns cmd.Wait. Every receipt comes from the
// authenticated POST path of the specific child started by this process.
func (w *supervisor) trial(ctx context.Context, st *upgrader.State) error {
	rollback := st.Journal.Phase == upgrader.AutoRollback
	want := st.Highest.Digest
	if rollback {
		want = st.Current.Digest
	}
	if e := w.start(ctx, want); e != nil {
		return e
	}
	child := w.child
	child.trial = true
	start, deadline := st.Journal.WindowBounds()
	var trial *upgrader.Trial
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	accept := func(beat daemonBeat) error {
		if beat.At.Uptime >= deadline {
			return nil
		}
		if trial == nil {
			var e error
			trial, e = w.s.Bind(st, beat.Identity, egress.NodeTimeout)
			if e != nil {
				return e
			}
		}
		return trial.Heartbeat(beat.Identity, beat.Sequence, beat.At)
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-child.done:
			return upgrader.ErrUnhealthy
		case beat, ok := <-child.beats:
			if !ok {
				return upgrader.ErrUnhealthy
			}
			if e := accept(beat); e != nil {
				return e
			}
		case <-tick.C:
		}
		// A timer and receipts may both be ready after a slow Bind/fsync.
		// Process already queued receipts in order before sampling liveness.
		if e := child.drainBeats(accept); e != nil {
			return e
		}
		now, e := upgrader.SystemClock()
		if e != nil || now.Boot != start.Boot || now.Uptime < start.Uptime || !child.alive() ||
			!rollback && w.s.RollbackRequested(st) {
			return upgrader.ErrUnhealthy
		}
		if trial == nil {
			if now.Uptime >= deadline {
				return upgrader.ErrUnhealthy
			}
			continue
		}
		ok, e := trial.Check(now, child.alive(), rollback)
		if e != nil {
			return e
		}
		if ok {
			if e = w.s.Commit(st, trial, now, child.alive()); e != nil {
				return e
			}
			child.trial = false
			return nil
		}
	}
}

func (c *daemonChild) drainBeats(accept func(daemonBeat) error) error {
	// Bound a pass even if a misbehaving child writes continuously.
	for range cap(c.beats) {
		select {
		case b, ok := <-c.beats:
			if !ok {
				return upgrader.ErrUnhealthy
			}
			if err := accept(b); err != nil {
				return err
			}
		default:
			return nil
		}
	}
	return nil
}

func (w *supervisor) recover(ctx context.Context, st *upgrader.State) error {
	if e := w.child.stopOrKill(); e != nil {
		return w.s.Manual(st)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stamp, e := upgrader.SystemClock()
	if e != nil {
		return w.s.Manual(st)
	}
	if e = w.s.Rollback(st, stamp); e != nil {
		return e
	}
	if e = waitForSessionExpiry(ctx); e != nil {
		return e
	}
	if e = w.trial(ctx, st); e != nil {
		if stopErr := w.child.stopOrKill(); stopErr != nil {
			return w.s.Manual(st)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return w.s.Manual(st)
	}
	return nil
}

func (w *supervisor) replace(ctx context.Context, attempt string) error {
	// A stale, expired or superseded request must never stop the old child.
	lock, e := w.s.Lock()
	if e != nil {
		return w.child.send("open")
	}
	defer lock.Close()
	st, e := w.s.Load()
	if e != nil || st.Journal.Attempt != attempt || w.s.CanSwitch(&st, time.Now()) != nil {
		return w.child.send("open")
	}
	if e = w.child.stop(); e != nil {
		return w.s.Manual(&st)
	}
	if e = waitForSessionExpiry(ctx); e != nil {
		return e
	}
	if e = w.s.Switch(&st, upgrader.SystemClock, time.Now()); e == nil {
		e = w.trial(ctx, &st)
	}
	if e != nil {
		if st.Journal.Phase == upgrader.Draining {
			// The validity boundary elapsed between stop and swap. The active
			// pathname has not changed, so resume only the previous verified image.
			if err := w.start(ctx, st.Current.Digest); err != nil {
				return err
			}
			return w.child.send("open")
		}
		if e = w.recover(ctx, &st); e != nil {
			return e
		}
	}
	return w.child.send("open")
}

func (w *supervisor) resume(ctx context.Context, t upgrader.Target) error {
	lock, e := w.s.Lock()
	if e != nil {
		return e
	}
	defer lock.Close()
	st, e := w.s.Load()
	if e != nil || st.Target != t {
		return upgrader.ErrRecovery
	}
	switch st.Journal.Phase {
	case upgrader.ManualRecovery:
		return upgrader.ErrRecovery
	case upgrader.Swapping, upgrader.Restarting, upgrader.HealthCommit, upgrader.AutoRollback:
		if e = w.recover(ctx, &st); e != nil {
			return e
		}
	case upgrader.Committed, upgrader.RolledBack:
		// Antivirus or another process may still hold the retired file. Leave
		// it intact and let preparation retry before the next switch.
		_ = w.s.Cleanup(&st)
	}
	if w.child == nil {
		if e = waitForSessionExpiry(ctx); e != nil {
			return e
		}
		if e = w.start(ctx, st.Current.Digest); e != nil {
			return e
		}
	}
	return w.child.send("open")
}

func (a *app) supervise(ctx context.Context, s *upgrader.StateStore, t upgrader.Target, args []string) error {
	lock, e := s.Supervise()
	if e != nil {
		return e
	}
	defer lock.Close()
	childArgs := []string{"daemon"}
	if !a.implicitConfig {
		childArgs = []string{"--config", a.config, "daemon"}
	}
	w := supervisor{s: s, args: append(childArgs, args...)}
	defer func() { _ = w.child.stopOrKill() }()
	if e = w.resume(ctx, t); e != nil {
		return e
	}
	var pending string
	var forced, announced bool
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.child.done:
			return upgrader.ErrUnhealthy
		case beat, ok := <-w.child.beats:
			if !ok {
				return upgrader.ErrUnhealthy
			}
			if !announced {
				if e = a.status("Connected"); e != nil {
					return e
				}
				announced = true
			}
			if pending != "" && beat.Drained {
				if e = w.replace(ctx, pending); e != nil {
					return e
				}
				pending, forced = "", false
			}
		case <-ticker.C:
			st, err := s.Load()
			if err != nil || st.Journal.Phase != upgrader.Draining || st.Journal.Attempt != pending && pending != "" || !time.Now().Before(st.Journal.Expires) {
				if pending != "" {
					if e = w.child.send("open"); e != nil {
						return e
					}
					pending, forced = "", false
				}
				continue
			}
			if !announced {
				continue
			}
			if pending == "" {
				if err = s.CanSwitch(&st, time.Now()); err != nil {
					continue
				}
				pending = st.Journal.Attempt
				if !st.Journal.Force {
					if e = w.child.send("idle"); e != nil {
						return e
					}
				}
			}
			if st.Journal.Force && !forced {
				forced = true
				if e = w.child.send("force"); e != nil {
					return e
				}
			}
		}
	}
}
