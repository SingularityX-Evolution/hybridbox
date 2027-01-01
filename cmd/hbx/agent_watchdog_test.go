//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func TestAgentSupervisorGlobals(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("HBX_CONFIG", "")
	want, err := filepath.Abs("agent.json")
	checkUpdate(t, err)
	for _, args := range [][]string{
		{"--config", "agent.json", "agent", "--supervise", "--json", "--quiet"},
		{"agent", "--supervise", "--config", "agent.json", "-o", "json", "-q"},
		{"agent", "--delegate-updates", "--output=json", "--config=agent.json", "--supervise", "-q"},
		{"update", "--agent", "--config", "agent.json", "--json", "-q"},
		{"update", "-q", "--agent", "-o", "json", "--watchdog", "--config", "agent.json", "--", "--poll", "1s"},
		{"update", "--agent", "--rollback", "--output", "json", "--quiet", "--config=agent.json"},
	} {
		a := app{out: io.Discard, errout: io.Discard}
		if err := a.dispatch(t.Context(), args); err == nil || !a.json || !a.quiet || !a.explicitConfig || a.config != want {
			t.Fatalf("lost global %v: %v (%q, %t, %t)", args, err, a.config, a.json, a.quiet)
		}
	}
	for _, flag := range []string{"--force-active", "--daemon", "--root", "--host-helper"} {
		if run(t.Context(), []string{"update", "--agent", flag}, nil, io.Discard, io.Discard) == nil {
			t.Fatal(flag)
		}
	}
}

func testAgentCycle(st upgrader.State, id string, epoch int64) upgrader.AgentCycle {
	now := time.Now().UTC()
	b := protocol.Handover{Project: "poc", NodeID: "node-test", InstanceID: id, LeaseEpoch: epoch, AttemptID: st.Journal.Attempt}
	r := protocol.ReportReceipt{NodeID: b.NodeID, Accepted: true, InstanceID: id, LeaseEpoch: epoch, LeaseExpiresAt: now.Add(30 * time.Second), ServerTime: now, AccessLeaseEpoch: epoch}
	return upgrader.AgentCycle{Binding: b, Receipt: r, CommandsEpoch: epoch, EventsSynced: true, Transport: true, Probed: true, Mode: component.Security}
}

func TestAgentWatchdogWindow(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), []byte("old"), []byte("new"))
	st := f.load()
	old := testAgentCycle(st, "old", 1)
	for _, mode := range []component.Mode{component.Notify, component.Off} {
		if f.store.AgentAllowed(&st, mode, time.Now()) {
			t.Fatal(mode)
		}
	}
	if f.store.AgentAllowed(&st, component.Security, st.Journal.Expires) {
		t.Fatal("expired")
	}
	start := upgrader.Stamp{Boot: "boot", Uptime: time.Hour}
	clock := func() (upgrader.Stamp, error) { return start, nil }
	if f.store.Switch(&st, clock, time.Now()) == nil {
		t.Fatal("unfenced switch")
	}
	checkUpdate(t, f.store.FenceAgent(&st, old, time.Now()))
	checkUpdate(t, f.store.Switch(&st, clock, time.Now()))
	st = f.load()
	if st.Journal.Start != start || st.Journal.Deadline != start.Uptime+time.Minute || f.store.Switch(&st, clock, time.Now()) == nil {
		t.Fatal("window reset")
	}
	id := upgrader.Identity{Instance: "new", Start: "pipe", PID: 123, Digest: st.Highest.Digest}
	c := testAgentCycle(st, "new", 2)
	for _, bad := range []upgrader.AgentCycle{old, testAgentCycle(st, "old", 2), testAgentCycle(st, "new", 1)} {
		if _, err := f.store.BindAgent(&st, id, bad); err == nil {
			t.Fatal("stale holder")
		}
	}
	trial, err := f.store.BindAgent(&st, id, c)
	checkUpdate(t, err)
	at := func(s time.Duration) upgrader.Stamp {
		return upgrader.Stamp{Boot: start.Boot, Uptime: start.Uptime + s*time.Second}
	}
	for _, mutate := range []func(*upgrader.AgentCycle){
		func(c *upgrader.AgentCycle) { c.Probed = false },
		func(c *upgrader.AgentCycle) { c.Receipt.InstanceID = "foreign" },
		func(c *upgrader.AgentCycle) { c.Receipt.Accepted = false },
		func(c *upgrader.AgentCycle) { c.Receipt.LeaseEpoch = 1 },
		func(c *upgrader.AgentCycle) { c.CommandsEpoch = 1 },
		func(c *upgrader.AgentCycle) { c.EventsSynced = false },
	} {
		bad := c
		mutate(&bad)
		if trial.AgentHeartbeat(id, 1, at(45), bad) == nil {
			t.Fatal("unverified cycle")
		}
	}
	checkUpdate(t, trial.AgentHeartbeat(id, 1, at(45), c))
	if trial.AgentHeartbeat(id, 2, at(55), c) == nil || f.store.Commit(&st, trial, at(60), true) == nil {
		t.Fatal("counted replay")
	}
	c.Receipt.ServerTime = c.Receipt.ServerTime.Add(time.Second)
	checkUpdate(t, trial.AgentHeartbeat(id, 2, at(55), c))
	if f.store.Commit(&st, trial, at(59), true) == nil || f.store.Commit(&st, trial, at(60), false) == nil || f.load().RollbackFloor != 1 {
		t.Fatal("premature commit")
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, "release.json"))
	checkUpdate(t, err)
	f.write("release.json", []byte("withdrawn"))
	if f.store.Commit(&st, trial, at(60), true) == nil {
		t.Fatal("committed withdrawn release")
	}
	f.write("release.json", raw)
	checkUpdate(t, f.store.Commit(&st, trial, at(60), true))
	if f.load().RollbackFloor != 2 || st.Journal.Phase != upgrader.Committed {
		t.Fatal("failed commit")
	}
}

func TestFailedAgentTrialSingleRollback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	self, err := os.Executable()
	checkUpdate(t, err)
	for mode, script := range map[string]string{"crash": "exit 2", "hang": "exec \"$1\" -test.run=^TestStalledTrialChild$"} {
		t.Run(mode, func(t *testing.T) {
			old := []byte("#!/bin/sh\nexit 3\n")
			candidate := []byte("#!/bin/sh\n" + script + "\n")
			f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), old, candidate)
			st := f.load()
			checkUpdate(t, f.store.FenceAgent(&st, testAgentCycle(st, "old", 1), time.Now()))
			checkUpdate(t, f.store.Switch(&st, upgrader.SystemClock, time.Now()))
			// Use the actual watchdog window. A separate wall-clock deadline
			// can cancel recovery mid-fsync on a busy runner.
			ctx := t.Context()
			w := supervisor{agent: true, s: f.store, args: []string{self}}
			defer func() { _ = w.child.stopOrKill() }()
			if !errors.Is(w.trial(ctx, &st), upgrader.ErrUnhealthy) {
				t.Fatal("bad trial accepted")
			}
			failed := w.child
			failed.stopGrace = 10 * time.Millisecond
			if err := w.recover(ctx, &st); !errors.Is(err, upgrader.ErrRecovery) || failed.alive() || w.child.alive() {
				t.Fatalf("recovery error=%v phase=%s trial alive=%t restored alive=%t", err, st.Journal.Phase, failed.alive(), w.child.alive())
			}
			st = f.load()
			digest, err := f.store.Digest()
			checkUpdate(t, err)
			if st.Journal.Phase != upgrader.ManualRecovery || !st.Journal.RollbackUsed || st.RollbackFloor != 1 || digest != updateDigest(old) || !slices.Equal(st.Frozen, []string{updateDigest(candidate)}) {
				t.Fatal("broken quarantine")
			}
			if !errors.Is(w.resume(ctx, st.Target), upgrader.ErrRecovery) || f.load().Journal.Attempt != st.Journal.Attempt {
				t.Fatal("retried after manual recovery")
			}
		})
	}
}

func TestAgentInterruptedRelease(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), []byte("old"), []byte("new"))
	st := f.load()
	old := testAgentCycle(st, "old", 1)
	checkUpdate(t, f.store.FenceAgent(&st, old, time.Now()))
	checkUpdate(t, f.store.CancelFence(&st))
	if f.load().Journal.Agent != nil {
		t.Fatal("cancel did not remove intent")
	}
	checkUpdate(t, f.store.FenceAgent(&st, old, time.Now()))
	st = f.load()
	checkUpdate(t, f.store.Rollback(&st, upgrader.Stamp{Boot: "restart", Uptime: time.Hour}))
	if st.Journal.Phase != upgrader.AutoRollback || !st.Journal.RollbackUsed || st.Journal.Agent.LastInstance != "old" {
		t.Fatal("ambiguous release was retried")
	}
}

func TestAgentSecurityRequiresPositiveAdvisory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), []byte("old"), []byte("new"))
	st := f.load()
	image := []byte("ordinary")
	b := f.bundle(3, image)
	var advisory upgrader.Advisory
	checkUpdate(t, json.Unmarshal(b.Security.Signed, &advisory))
	advisory.SecurityFix = false
	b.Security = f.sign(advisory, f.security)
	f.write("release.json", updateJSON(t, b))
	f.cache(image)
	checkUpdate(t, f.store.Prepare(t.Context(), &st, upgrader.DownloadOptions{}, false, func(context.Context, string, upgrader.Release) error { return nil }))
	if f.store.AgentAllowed(&st, component.Security, time.Now()) || !f.store.AgentAllowed(&st, component.AutoMinor, time.Now()) {
		t.Fatal("ordinary and security releases confused")
	}
}

func TestAgentShutdownGraceAndDiagnostics(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	// The child keeps its simulated cleanup work alive beyond the daemon
	// grace period. Its diagnostics may never enter the beat reader.
	old := []byte("#!/bin/sh\ncat >/dev/null\nsleep 6\necho cleanup-complete >&2\n")
	f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), old, []byte("new"))
	var diagnostics bytes.Buffer
	w := supervisor{agent: true, s: f.store, stderr: &diagnostics}
	checkUpdate(t, w.start(t.Context(), updateDigest(old)))
	if w.child.stopGrace != 45*time.Second {
		t.Fatal("initial agent grace")
	}
	w.setTrial(true)
	if w.child.stopGrace != 5*time.Second {
		t.Fatal("trial grace changed")
	}
	w.setTrial(false)
	start := time.Now()
	checkUpdate(t, w.child.stopOrKill())
	if time.Since(start) <= 5*time.Second || w.child.alive() || w.child.exitErr != nil || diagnostics.String() != "cleanup-complete\n" {
		t.Fatal("lost child cleanup or diagnostics", w.child.exitErr)
	}
	if _, ok := <-w.child.beats; ok {
		t.Fatal("stderr leaked onto stdout")
	}
	w.agent = false
	w.setTrial(false)
	if w.child.stopGrace != 5*time.Second {
		t.Fatal("daemon grace changed")
	}
}
