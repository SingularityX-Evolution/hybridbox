//go:build !windows && !hbx_client_only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type emergencyFixture struct {
	state, root, home, lima string
}

func newEmergencyFixture(t *testing.T) emergencyFixture {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("Mac CLI with local Lima fixture")
	}
	state := t.TempDir()
	root := filepath.Join(state, "runtime", "mac")
	if err := runtimeutil.InitRoot(root, "hybridbox/mac-vz/v1"); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "lima")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	lima := filepath.Join(state, "offline-lima")
	const script = `#!/bin/sh
set -eu
test "$1" = "--tty=false"
echo "$*" >> "$LIMA_HOME/calls"
case "$2 $3" in
"list --json")
  if test -f "$LIMA_HOME/$4/fail"; then exit 1; fi
  printf '{"name":"%s","status":"%s"}\n' "$4" "$(cat "$LIMA_HOME/$4/status")"
  ;;
"stop --force")
  if test ! -f "$LIMA_HOME/$4/stuck"; then echo Stopped > "$LIMA_HOME/$4/status"; fi
  ;;
"disk delete") rm "$LIMA_HOME/_disks/$4/datadisk" ;;
*) exit 2 ;;
esac
`
	if err := os.WriteFile(lima, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return emergencyFixture{state, root, home, lima}
}

func (f emergencyFixture) add(t *testing.T, id, status string) string {
	t.Helper()
	name := runtimeutil.ShortID("s", id)
	disk := runtimeutil.ShortID("w", "disk-"+id)
	dir := filepath.Join(f.root, "instances", id)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	r := map[string]any{"Sandbox": protocol.Sandbox{ID: id, Runtime: "mac-vz", WorkDiskID: "disk-" + id}, "Name": name, "Disk": disk, "Dir": dir, "Port": port}
	if err := runtimeutil.AtomicJSON(filepath.Join(dir, "record.json"), r); err != nil {
		t.Fatal(err)
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(f.home, name, "status"), []byte(status), 0600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(f.home, "_disks", disk, "datadisk")
	if err := runtimeutil.AtomicWrite(work, []byte("work"), 0600); err != nil {
		t.Fatal(err)
	}
	return work
}

func (f emergencyFixture) invoke(t *testing.T, fail bool, args ...string) emergencyReceipt {
	t.Helper()
	var out, stderr bytes.Buffer
	argv := append([]string{"--config", filepath.Join(f.state, "missing-client.json"), "node"}, args...)
	argv = append(argv, "--state", f.state, "--lima", f.lima)
	err := run(context.Background(), argv, strings.NewReader(""), &out, &stderr)
	if fail != (err != nil) {
		t.Fatalf("err=%v stdout=%s stderr=%s", err, out.String(), stderr.String())
	}
	var result emergencyReceipt
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Success == nil || result.Failed == nil || result.Skipped == nil || result.Live == nil {
		t.Fatalf("invalid receipt %s %v", out.String(), err)
	}
	return result
}

func TestOfflinePanicStopOnePreservesWorkAndBlocksReissue(t *testing.T) {
	f := newEmergencyFixture(t)
	work := f.add(t, "one", "Running")
	f.add(t, "two", "Running")
	got := f.invoke(t, false, "panic-stop", "one")
	if len(got.Success) != 1 || got.Success[0].ID != "one" || len(got.Failed)+len(got.Skipped) != 0 {
		t.Fatal(got)
	}
	if data, _ := os.ReadFile(work); string(data) != "work" {
		t.Fatal("work was modified")
	}
	calls, _ := os.ReadFile(filepath.Join(f.home, "calls"))
	if strings.Contains(string(calls), runtimeutil.ShortID("s", "two")) || !strings.Contains(string(calls), "stop --force "+runtimeutil.ShortID("s", "one")) || strings.Contains(string(calls), "disk delete") {
		t.Fatal(string(calls))
	}
	a := macvz.New(macvz.Config{StateDir: f.root, LimaBinary: f.lima})
	if _, err := a.Endpoint(context.Background(), "one"); err == nil {
		t.Fatal("issued endpoint while panic-stopped")
	}
	if _, err := a.Endpoint(context.Background(), "two"); err != nil {
		t.Fatal(err)
	}
	if got := f.invoke(t, false, "panic-stop", "one", "--destroy-workdisk"); len(got.Success) != 1 {
		t.Fatal(got)
	}
	if _, err := os.Stat(work); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("work still present")
	}
}

func TestOfflinePanicStopAllContinuesAfterFailure(t *testing.T) {
	f := newEmergencyFixture(t)
	f.add(t, "a", "Running")
	f.add(t, "b", "Stopped")
	f.add(t, "c", "Running")
	if err := os.WriteFile(filepath.Join(f.home, runtimeutil.ShortID("s", "a"), "fail"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	got := f.invoke(t, true, "panic-stop", "--all")
	if len(got.Success) != 1 || got.Success[0].ID != "c" || len(got.Failed) != 1 || got.Failed[0].ID != "a" || len(got.Skipped) != 1 || got.Skipped[0].ID != "b" {
		t.Fatal(got)
	}
}

func TestUnconfirmedPanicStopCannotRemoveDisk(t *testing.T) {
	f := newEmergencyFixture(t)
	work := f.add(t, "one", "Running")
	if err := os.WriteFile(filepath.Join(f.home, runtimeutil.ShortID("s", "one"), "stuck"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := f.invoke(t, true, "panic-stop", "one", "--destroy-workdisk"); len(got.Failed) != 1 {
		t.Fatal(got)
	}
	if data, _ := os.ReadFile(work); string(data) != "work" {
		t.Fatal("unconfirmed stop removed work")
	}
}

func TestOfflineDrainListsLiveAndBlocksCreateEvenAfterAgentRestart(t *testing.T) {
	f := newEmergencyFixture(t)
	f.add(t, "one", "Running")
	f.add(t, "two", "Stopped")
	got := f.invoke(t, false, "drain")
	if !got.Drained || got.Marker != filepath.Join(f.root, ".drain") || len(got.Live) != 1 || got.Live[0].ID != "one" || len(got.Skipped) != 1 {
		t.Fatal(got)
	}
	if info, err := os.Stat(got.Marker); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("drain marker absent or public")
	}
	a := macvz.New(macvz.Config{StateDir: f.root, LimaBinary: f.lima})
	if _, err := a.Create(context.Background(), protocol.Sandbox{ID: "another"}); err == nil || !strings.Contains(err.Error(), "drained") {
		t.Fatal(err)
	}
	if _, err := a.Endpoint(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	if got := f.invoke(t, false, "drain"); len(got.Live) != 1 {
		t.Fatal(got)
	}
	if got := f.invoke(t, false, "panic-stop", "one"); len(got.Success) != 1 {
		t.Fatal(got)
	}
}

func TestEmergencyRejectsWrongOwnerAndSymlink(t *testing.T) {
	f := newEmergencyFixture(t)
	f.add(t, "one", "Running")
	if err := os.Symlink(filepath.Join(f.root, "instances", "one"), filepath.Join(f.root, "instances", "foreign")); err != nil {
		t.Fatal(err)
	}
	if got := f.invoke(t, true, "panic-stop", "foreign"); len(got.Failed) != 1 {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(f.root, ".sbx-owner"), []byte("different runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := f.invoke(t, true, "drain"); got.Drained {
		t.Fatal(got)
	}
	if _, err := os.Stat(filepath.Join(f.home, "calls")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unverified runtime contacted")
	}
}

func TestDrainBeforeFirstVMAndCanceledLockWait(t *testing.T) {
	root := filepath.Join(t.TempDir(), "mac")
	node := emergencyNode{root, "hybridbox/mac-vz/v1", nil}
	out := emergencyReceipt{Command: "drain"}
	if err := node.run(context.Background(), "", false, &out); err != nil || !out.Drained {
		t.Fatal(out, err)
	}
	unlock, err := runtimeutil.Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := node.act(ctx, "one", false, false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestEmergencyRejectsAmbiguousTargets(t *testing.T) {
	for _, args := range [][]string{{"panic-stop"}, {"panic-stop", "--all", "one"}, {"panic-stop", "../escape"}, {"panic-stop", "one", "two"}, {"drain", "one"}, {"drain", "--destroy-workdisk"}} {
		var out bytes.Buffer
		if err := run(context.Background(), append([]string{"node"}, args...), strings.NewReader(""), &out, &out); err == nil {
			t.Fatal(args)
		}
	}
}

func TestEmergencyFirecrackerWaitsOnlyForItsSandbox(t *testing.T) {
	root := t.TempDir()
	h := &firecracker.Helper{Config: firecracker.HostConfig{StateDir: root}}
	n := emergencyNode{root, "hybridbox/firecracker/v1", h}
	unlock, err := h.LockSandbox(t.Context(), "one")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if _, err = n.act(ctx, "one", false, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	release, err := runtimeutil.Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel = context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	// Validation of a missing target is immediate even with both locks held.
	if _, err = n.act(ctx, "two", false, false); err == nil || !strings.Contains(err.Error(), "instance directory") {
		t.Fatal(err)
	}
}
