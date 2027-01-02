//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/devidp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func rollbackCLI(t *testing.T, ok bool, args ...string) protocol.RollbackReport {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), args, strings.NewReader(""), &stdout, &stderr)
	var report protocol.RollbackReport
	if ok {
		if err != nil || json.Unmarshal(stdout.Bytes(), &report) != nil || len(report.Blockers) != 0 {
			t.Fatal(err, stdout.String(), stderr.String())
		}
	} else if err == nil || classify(err).Exit == 0 || stdout.Len() != 0 || json.Unmarshal(stderr.Bytes(), &report) != nil || report.Code != "rollback_blocked" || len(report.Blockers) == 0 {
		t.Fatalf("CLI did not fail closed: %s %s %v", stdout.String(), stderr.String(), err)
	}
	t.Logf("CLI %s %s", args[1], report.Error())
	return report
}

func TestRollbackControlCLI(t *testing.T) {
	state := filepath.Join(t.TempDir(), "control")
	call := func(ok bool, action string, extra ...string) protocol.RollbackReport {
		return rollbackCLI(t, ok, append([]string{"control", "rollback", action, "--state", state}, extra...)...)
	}
	call(false, "preflight")
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("missing control was initialized")
	}
	idp := httptest.NewUnstartedServer(nil)
	dev, err := devidp.New("http://"+idp.Listener.Addr().String(), "sbx")
	checkUpdate(t, err)
	idp.Config.Handler = dev.Handler()
	idp.Start()
	defer idp.Close()
	srv, err := control.New(control.Config{StateDir: state, Issuer: idp.URL, ClientID: "sbx", Project: "poc", Members: map[string]string{"alice": "owner"}})
	checkUpdate(t, err)
	call(false, "freeze")
	checkUpdate(t, srv.Close())
	call(false, "preflight")
	call(true, "freeze")
	pre := call(true, "preflight")
	// A frozen but unverified source must be rejected before any target IO.
	// An absent CA prevents even a regressed target path from dialing.
	dir := t.TempDir()
	cfg := filepath.Join(dir, "target.json")
	raw, err := json.Marshal(control.DatabaseConfig{Driver: "postgres", Host: "fixture.invalid", Port: 55443, User: "fixture", Password: "test", Database: "offline", SSLMode: "verify-full", SSLRootCert: filepath.Join(dir, "missing-ca")})
	checkUpdate(t, err)
	checkUpdate(t, os.WriteFile(cfg, raw, 0600))
	for _, action := range []string{"backup", "db-export", "db-migrate"} {
		dest := filepath.Join(dir, action)
		args := []string{"control", action, "--state", state, "--output", dest}
		if action == "db-migrate" {
			args = append(args, "--database-config", cfg)
		}
		blocked := rollbackCLI(t, false, args...)
		if !strings.Contains(blocked.Error(), "snapshot_changed") {
			t.Fatal(blocked)
		}
		if _, err = os.Stat(dest); !os.IsNotExist(err) {
			t.Fatal("blocked transfer created a destination", err)
		}
	}
	call(false, "verify", "--snapshot", "stale")
	if !call(true, "verify", "--snapshot", pre.Snapshot).Verified {
		t.Fatal("receipt missing")
	}
	call(true, "resume")
	call(false, "verify", "--snapshot", pre.Snapshot)
}

func TestRollbackNodeCLI(t *testing.T) {
	root := t.TempDir()
	mac := filepath.Join(root, "mac")
	binary := filepath.Join(root, "mock-lima")
	checkUpdate(t, os.WriteFile(binary, []byte("#!/bin/sh\ncase \"$2\" in list|disk) echo '[]';; *) exit 1;; esac\n"), 0700))
	call := func(ok bool, action string, extra ...string) protocol.RollbackReport {
		return rollbackCLI(t, ok, append([]string{"node", "rollback", action, "--runtime-state", root, "--lima", binary}, extra...)...)
	}
	call(false, "preflight")
	checkUpdate(t, runtimeutil.InitRoot(mac, "hybridbox/mac-vz/v1"))
	unlock, err := runtimeutil.Lock(mac)
	checkUpdate(t, err)
	unlock()
	for _, dir := range []string{"instances", "lima/_disks"} {
		checkUpdate(t, os.MkdirAll(filepath.Join(mac, dir), 0700))
	}
	pre := call(true, "preflight")
	if !call(true, "verify", "--snapshot", pre.Snapshot).Verified {
		t.Fatal("receipt missing")
	}
	checkUpdate(t, os.Mkdir(filepath.Join(mac, "lima", "_disks", "unknown"), 0700))
	call(false, "verify", "--snapshot", pre.Snapshot)
}

func TestRollbackAgentSupervisorAndStore(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		t.Skip("Darwin user install")
	}
	f := pendingRoleUpdate(t, updateOptions{agent: true}.target(), []byte("old"), []byte("new"))
	st := f.load()
	checkUpdate(t, f.store.FenceAgent(&st, testAgentCycle(st, "old", 1), time.Now()))
	stamp := upgrader.Stamp{Boot: "boot", Uptime: time.Hour}
	clock := func() (upgrader.Stamp, error) { return stamp, nil }
	f.store.AgentGuard = nil
	if f.store.Switch(&st, clock, time.Now()) == nil {
		t.Fatal("missing guard")
	}
	denied := errors.New("inventory blocked")
	f.store.AgentGuard = func(func() error) error { return denied }
	if err := f.store.Switch(&st, clock, time.Now()); !errors.Is(err, denied) || f.load().Journal.Phase != upgrader.Draining {
		t.Fatal(err)
	}
	f.store.AgentGuard = func(move func() error) error { return move() }
	checkUpdate(t, f.store.Switch(&st, clock, time.Now()))
	f.store.AgentGuard = func(func() error) error { return denied }
	w := supervisor{s: f.store, agent: true}
	rollbackCLI(t, false, "update", "--agent", "--rollback", "--config", filepath.Join(t.TempDir(), "missing.json"))
	if f.store.RollbackRequested(&st) {
		t.Fatal("missing config published rollback intent")
	}
	for _, run := range []func() error{
		f.store.RequestRollback,
		func() error { return f.store.Rollback(&st, stamp) },
		func() error { return w.recover(t.Context(), &st) },
		func() error { return w.resume(t.Context(), st.Target) },
	} {
		if err := run(); !errors.Is(err, denied) {
			t.Fatal(err)
		}
		current, err := os.ReadFile(f.store.Path())
		if err != nil || string(current) != "new" || f.load().Journal.Phase != upgrader.Restarting || f.store.RollbackRequested(&st) || st.Journal.RollbackUsed {
			t.Fatal("rollback mutated a blocked transaction")
		}
	}
	f.store.AgentGuard = func(move func() error) error { return move() }
	checkUpdate(t, f.store.RequestRollback())
	checkUpdate(t, f.store.Rollback(&st, stamp))
	current, err := os.ReadFile(f.store.Path())
	if err != nil || string(current) != "old" || f.load().Journal.Phase != upgrader.AutoRollback {
		t.Fatal("authorized rollback did not restore original")
	}
}

func TestRollbackUnscopedDowngrade(t *testing.T) {
	for _, current := range []string{"dev", "v0.3.7"} {
		if err := checkInstallVersion(current, release{Tag: "v0.3.6"}); err == nil || !strings.Contains(err.Error(), "unscoped_downgrade") {
			t.Fatal(err)
		}
	}
	checkUpdate(t, checkInstallVersion("v0.3.6", release{Tag: "v0.3.7"}))
}
