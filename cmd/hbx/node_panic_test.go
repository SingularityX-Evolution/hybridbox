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
	return f.addSandbox(t, protocol.Sandbox{ID: id, Runtime: "mac-vz", WorkDiskID: "disk-" + id}, status)
}

func (f emergencyFixture) addSandbox(t *testing.T, sandbox protocol.Sandbox, status string) string {
	t.Helper()
	id := sandbox.ID
	name := runtimeutil.ShortID("s", id)
	disk := runtimeutil.ShortID("w", sandbox.WorkDiskID)
	dir := filepath.Join(f.root, "instances", id)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	r := map[string]any{"Sandbox": sandbox, "Name": name, "Disk": disk, "Dir": dir, "Port": port, "VolumePending": sandbox.VolumeID != ""}
	if err := runtimeutil.AtomicJSON(filepath.Join(dir, "record.json"), r); err != nil {
		t.Fatal(err)
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(f.home, name, "status"), []byte(status), 0600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(f.home, "_disks", disk, "datadisk")
	if sandbox.VolumeID != "" {
		work = filepath.Join(f.state, "bds", sandbox.VolumeID, "1", "pending.wal")
	}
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

func TestOfflinePanicStopManagedWorkspace(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		destroy      bool
	}{
		{"isolate", "Running", false},
		{"already-stopped", "Stopped", false},
		{"reject-destroy", "Running", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEmergencyFixture(t)
			s := protocol.Sandbox{ID: "one", Runtime: "mac-vz", WorkDiskID: "disk-one", VolumeID: "vol-one", VolumeWriterEpoch: 1}
			wal := f.addSandbox(t, s, tc.status)
			args := []string{"panic-stop", s.ID}
			if tc.destroy {
				args = append(args, "--destroy-workdisk")
			}
			got := f.invoke(t, tc.destroy, args...)
			switch {
			case tc.destroy:
				if len(got.Failed) != 1 || got.Failed[0].Error != "managed workspaces require volume deletion" {
					t.Fatal(got)
				}
			case tc.status == "Stopped":
				if len(got.Skipped) != 1 || got.Skipped[0].State != "stopped" {
					t.Fatal(got)
				}
			default:
				if len(got.Success) != 1 || got.Success[0].State != "isolated" {
					t.Fatal(got)
				}
			}
			var record struct{ VolumePending, Unclean bool }
			if err := runtimeutil.ReadJSON(filepath.Join(f.root, "instances", s.ID, "record.json"), &record); err != nil || !record.VolumePending || !record.Unclean {
				t.Fatal("missing pending writer evidence", record, err)
			}
			if data, err := os.ReadFile(wal); err != nil || string(data) != "work" {
				t.Fatal("panic-stop changed the WAL", err)
			}
			if data, err := os.ReadFile(filepath.Join(f.home, runtimeutil.ShortID("s", s.ID), "status")); err != nil || strings.TrimSpace(string(data)) != "Stopped" {
				t.Fatal("managed VM not stopped", err)
			}
		})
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
	if state, err := n.act(ctx, "two", false, false); err != nil || state != "absent" {
		t.Fatal(state, err)
	}
}

func TestPanicMarkerNeverRecreatesRetiredTarget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "warm-one")
	record := filepath.Join(dir, "record.json")
	if err := runtimeutil.AtomicJSON(record, struct{}{}); err != nil {
		t.Fatal(err)
	}
	if err := validateTarget(dir, "warm-one"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := writePanicMarker(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retired instance resurrected", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writePanicMarker(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", record); err != nil {
		t.Fatal(err)
	}
	if err := writePanicMarker(dir); err == nil {
		t.Fatal("accepted symlink record")
	}
	if _, err := os.Lstat(filepath.Join(dir, "panic-stop")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestEmergencyFirecrackerCatalogHandoff(t *testing.T) {
	root := t.TempDir()
	h := &firecracker.Helper{Config: firecracker.HostConfig{StateDir: root}}
	n := emergencyNode{root, "hybridbox/firecracker/v1", h}
	if err := runtimeutil.InitRoot(root, n.kind); err != nil {
		t.Fatal(err)
	}
	// Deleted fixtures exercise actual ownership checks without signaling a VMM.
	publish := func(id, origin string) string {
		t.Helper()
		dir := filepath.Join(root, "instances", id)
		name := runtimeutil.ShortID("s", id)
		if origin != "" {
			name = runtimeutil.ShortID("s", origin)
		}
		if err := runtimeutil.AtomicJSON(filepath.Join(dir, "record.json"), map[string]any{
			"Sandbox": protocol.Sandbox{ID: id}, "Name": name, "Deleted": true, "Origin": origin,
		}); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	old := publish("warm-one", "")
	unlock, err := runtimeutil.Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	// While claim holds .lock, neither --all nor drain can publish a stale snapshot.
	for _, command := range []string{"panic-stop", "drain"} {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		out := emergencyReceipt{Command: command}
		err = n.run(ctx, "", false, &out)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || out.Drained {
			t.Fatal(out, err)
		}
		if _, err := os.Lstat(filepath.Join(old, "panic-stop")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	tenant := publish("tenant", "warm-one")
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	unlock()

	// A discard holding the first ID must not block other markers or the catalog.
	first := publish("a-blank", "")
	release, err := h.LockSandbox(t.Context(), "a-blank")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	out := emergencyReceipt{Command: "panic-stop"}
	go func() { done <- n.run(ctx, "", false, &out) }()
	for _, dir := range []string{first, tenant} {
		for {
			data, err := os.ReadFile(filepath.Join(dir, "panic-stop"))
			if err == nil && string(data) == "panic-stop\n" {
				break
			}
			select {
			case err := <-done:
				t.Fatal("returned before both markers", err)
			case <-ctx.Done():
				t.Fatal("marker not published", dir, err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	unlock, err = h.LockCatalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(first); err != nil {
		t.Fatal(err)
	}
	unlock()
	release()
	if err := <-done; err != nil || len(out.Failed) != 0 || len(out.Skipped) != 2 || out.Skipped[0] != (emergencyResult{ID: "a-blank", State: "absent"}) || out.Skipped[1].ID != "tenant" {
		t.Fatal(out, err)
	}
	for _, dir := range []string{first, old} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("resurrected", dir, err)
		}
	}

	// Retire the last record after drain releases the snapshot but before LocalState.
	out = emergencyReceipt{Command: "drain"}
	targets, err := n.publishTargets(ctx, "", true, &out)
	if err != nil || !out.Drained || len(targets) != 1 {
		t.Fatal(out, err)
	}
	if err := os.RemoveAll(tenant); err != nil {
		t.Fatal(err)
	}
	n.actOnTargets(ctx, targets, true, false, &out)
	if len(out.Failed) != 0 || len(out.Skipped) != 1 || out.Skipped[0] != (emergencyResult{ID: "tenant", State: "absent"}) {
		t.Fatal(out)
	}
}
