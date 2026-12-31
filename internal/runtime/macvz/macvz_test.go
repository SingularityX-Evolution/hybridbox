package macvz

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExplicitUnlimitedCountKeepsResourceAndOwnershipGuards(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	for _, unlimited := range []bool{false, true} {
		t.Run(fmt.Sprint(unlimited), func(t *testing.T) {
			a, _, s := fixture(t)
			a.cfg.UnlimitedVMs = unlimited
			unlock, err := a.begin()
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			for _, id := range []string{"existing-one", "existing-two"} {
				other := s
				other.ID, other.Name, other.WorkDiskID = id, id, "disk-"+id
				r := record{Sandbox: other, Name: runtimeutil.ShortID("s", id), Disk: runtimeutil.ShortID("w", other.WorkDiskID), Dir: filepath.Dir(a.recPath(id))}
				if err := os.MkdirAll(r.Dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := a.write(r); err != nil {
					t.Fatal(err)
				}
			}
			a.cfg.MaxVCPU = 2 // An explicit limit still applies with unlimited VM count.
			oversized := s
			oversized.Resources.VCPU = 3
			if _, err := a.Create(context.Background(), oversized); err == nil || !strings.Contains(err.Error(), "resource budget") {
				t.Fatalf("per-VM size protection lost: %v", err)
			}
			conflict := s
			conflict.WorkDiskID = "disk-existing-one"
			if _, err := a.Create(context.Background(), conflict); err == nil || !strings.Contains(err.Error(), "workspace disk already assigned") {
				t.Fatalf("workspace ownership protection lost: %v", err)
			}
			_, err = a.Create(context.Background(), s)
			if unlimited && err != nil {
				t.Fatalf("explicit unlimited rejected third instance: %v", err)
			}
			if !unlimited && (err == nil || !strings.Contains(err.Error(), "VM budget reached")) {
				t.Fatalf("default limit changed: %v", err)
			}
		})
	}
}

func TestWorkspaceSingleWriterRejectsAnotherSandboxWithoutMutation(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	for _, kind := range []string{"running", "stopped", "deleted-other-owner", "deleted-other-project"} {
		t.Run(kind, func(t *testing.T) {
			a, f, owner := fixture(t)
			ctx := context.Background()
			if _, err := a.Create(ctx, owner); err != nil {
				t.Fatal(err)
			}
			if kind != "running" {
				if _, err := a.Stop(ctx, owner.ID, false); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasPrefix(kind, "deleted-") {
				if err := a.DeleteCompute(ctx, owner.ID); err != nil {
					t.Fatal(err)
				}
			}
			r, err := a.read(owner.ID)
			if err != nil {
				t.Fatal(err)
			}
			disk := filepath.Join(a.home(), "_disks", r.Disk, "data")
			beforeDisk, err := os.Stat(disk)
			if err != nil {
				t.Fatal(err)
			}
			beforeData, err := os.ReadFile(disk)
			if err != nil {
				t.Fatal(err)
			}
			beforeRecord, err := os.ReadFile(a.recPath(owner.ID))
			if err != nil {
				t.Fatal(err)
			}
			beforeCalls, beforeState := len(f.calls), f.state
			other := owner
			other.ID, other.Name = "sb-two", "another-sandbox"
			if kind == "deleted-other-owner" {
				other.Owner = "another-owner"
			}
			if kind == "deleted-other-project" {
				other.Project = "another-project"
			}
			if _, err = a.Create(ctx, other); err == nil || !strings.Contains(err.Error(), "workspace disk already assigned") {
				t.Fatalf("same work disk was not rejected by ownership guard: %v", err)
			}
			if _, err = os.Stat(filepath.Dir(a.recPath(other.ID))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected sandbox wrote an instance directory: %v", err)
			}
			for _, call := range f.calls[beforeCalls:] {
				if !strings.Contains(call, "--version") && !(strings.HasPrefix(call, "/usr/bin/sandbox-exec -p ") && strings.HasSuffix(call, "/usr/bin/true")) {
					t.Fatalf("rejected sandbox reached a runtime command: %s", call)
				}
			}
			afterDisk, err := os.Stat(disk)
			if err != nil || !os.SameFile(beforeDisk, afterDisk) {
				t.Fatal("rejection replaced or removed the owned work disk", err)
			}
			afterData, err := os.ReadFile(disk)
			if err != nil || !bytes.Equal(beforeData, afterData) {
				t.Fatal("rejection modified the owned work disk", err)
			}
			afterRecord, err := os.ReadFile(a.recPath(owner.ID))
			if err != nil || !bytes.Equal(beforeRecord, afterRecord) || f.state != beforeState {
				t.Fatal("rejection modified existing compute ownership or running state", err)
			}
		})
	}
}

type fakeRunner struct {
	home          string
	state         string
	calls         []string
	badIdentity   bool
	helperFails   bool
	helperDigest  string
	helperCorrupt bool
}

func (f *fakeRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	for _, e := range env {
		if strings.HasPrefix(e, "LIMA_HOME=") {
			f.home = strings.TrimPrefix(e, "LIMA_HOME=")
		}
	}
	if len(args) == 1 && args[0] == "--hbx-vz-nbd" {
		return nil, errors.New("unpatched Lima")
	}
	if name == "ssh-keygen" {
		p := args[len(args)-1]
		os.WriteFile(p, []byte("fake private"), 0600)
		os.WriteFile(p+".pub", []byte("ssh-ed25519 dGVzdA==\n"), 0600)
		return nil, nil
	}
	if name == "/usr/bin/sandbox-exec" {
		if strings.Contains(strings.Join(args, " "), "start") {
			f.state = "Running"
		}
		return nil, nil
	}
	if name == "ssh" {
		if len(input) > 0 {
			if f.helperFails {
				return nil, errors.New("upload interrupted")
			}
			sum := sha256.Sum256(input)
			f.helperDigest = hex.EncodeToString(sum[:])
			if f.helperCorrupt {
				f.helperDigest = strings.Repeat("0", 64)
			}
			return []byte(f.helperDigest + "  /usr/local/bin/sbx-guest-helper\n"), nil
		}
		id := "sb-one"
		if f.badIdentity {
			id = "wrong-id"
		}
		output := id + "\nboot-1\n"
		if strings.Contains(args[len(args)-1], "sha256sum") {
			digest := f.helperDigest
			if digest == "" {
				digest = strings.Repeat("0", 64)
			}
			output += digest + "  /usr/local/bin/sbx-guest-helper\n"
		}
		return []byte(output), nil
	}
	if strings.Contains(strings.Join(args, " "), "--version") {
		return []byte("limactl version 2.2.1"), nil
	}
	switch args[1] {
	case "list":
		if f.state == "" {
			return nil, nil
		}
		return []byte(`{"name":"` + runtimeutil.ShortID("s", "sb-one") + `","status":"` + f.state + `"}`), nil
	case "disk":
		if args[2] == "create" {
			os.MkdirAll(filepath.Join(f.home, "_disks", args[3]), 0700)
			os.WriteFile(filepath.Join(f.home, "_disks", args[3], "data"), []byte("work"), 0600)
		}
	case "create":
		n := args[3]
		os.MkdirAll(filepath.Join(f.home, n), 0700)
		os.WriteFile(filepath.Join(f.home, n, "lima.yaml"), []byte("{}"), 0600)
		f.state = "Stopped"
	case "start":
		f.state = "Running"
	case "stop":
		f.state = "Stopped"
	case "delete":
		f.state = ""
	}
	return nil, nil
}
func fixture(t *testing.T) (*Adapter, *fakeRunner, protocol.Sandbox) {
	t.Helper()
	dir := os.Getenv("HBX_VZ_TEST_INPUTS")
	if dir == "" {
		dir = "/tmp"
	}
	root, e := os.MkdirTemp(dir, "sbx-vz-test-")
	if e != nil {
		t.Fatal(e)
	}
	temp := root
	t.Cleanup(func() {
		if err := os.RemoveAll(temp); err != nil {
			t.Error(err)
		}
	})
	root = filepath.Join(temp, "state")
	f := &fakeRunner{}
	// The fake runner never launches Lima or allocates real guest disks.
	// Keep admission and reservation accounting independent of the test host.
	a := New(Config{StateDir: root, Runner: f, LimaBinary: "/usr/bin/true"})
	a.hostCapacity = func(string) (protocol.NodeCapacity, error) {
		return protocol.NodeCapacity{TotalVCPU: 16, TotalMemoryMiB: 32768, DiskFreeBytes: 128 * gib}, nil
	}
	helper := filepath.Join(filepath.Dir(root), "helper")
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], 2)
	machine := uint16(183)
	if runtime.GOARCH == "amd64" {
		machine = 62
	}
	binary.LittleEndian.PutUint16(b[18:], machine)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint16(b[52:], 64)
	os.WriteFile(helper, b, 0600)
	s := protocol.Sandbox{ID: "sb-one", Name: "one", NodeID: "node-one", Project: "p", Owner: "u", Runtime: "mac-vz", Environment: protocol.Environment{ID: "ubuntu", Arch: runtime.GOARCH, Image: "https://example.invalid/ubuntu.img", ImageSHA256: strings.Repeat("a", 64), HelperPath: helper}, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}, WorkDiskID: "disk-one"}
	return a, f, s
}

func testLimaListAdapter(t *testing.T, script string) (*Adapter, record) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "limactl")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	a := New(Config{StateDir: filepath.Join(dir, "state"), LimaBinary: binary})
	const id = "sb-one"
	r := record{
		Sandbox:    protocol.Sandbox{ID: id, Resources: protocol.Resources{DiskGiB: 1}},
		Name:       runtimeutil.ShortID("s", id),
		Dir:        filepath.Dir(a.recPath(id)),
		Allocation: &allocationReservation{DiskBytes: gib},
	}
	return a, r
}

func TestDeleteComputeHandlesUnmatchedLimaInstance(t *testing.T) {
	a, r := testLimaListAdapter(t, `
case "$2" in
list)
	if [ "$3" != "--json" ] || [ -z "$4" ]; then exit 2; fi
	if [ -e "$LIMA_HOME/deleted" ]; then
		printf 'time="2026-12-13T12:00:00Z" level=warning msg="No instance matching %s found."\n' "$4" >&2
		printf 'time="2026-12-13T12:00:00Z" level=fatal msg="unmatched instances"\n' >&2
		exit 1
	fi
	printf '{"status":"Stopped"}\n'
	;;
delete)
	mkdir -p "$LIMA_HOME"
	touch "$LIMA_HOME/deleted"
	;;
*) exit 2 ;;
esac
`)
	unlock, err := a.begin()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := os.MkdirAll(r.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.write(r); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.DeleteCompute(ctx, r.Sandbox.ID); err != nil {
		t.Fatal(err)
	}
	state, err := a.inspect(ctx, r)
	if err != nil || state.State != "absent" || state.Ready || state.ID != r.Sandbox.ID || state.Reason != "AllocationPending" {
		t.Fatalf("inspect after delete = %+v, %v", state, err)
	}
	deleted, err := a.read(r.Sandbox.ID)
	if err != nil || !deleted.Deleted || deleted.Allocation != nil {
		t.Fatalf("delete did not clear allocation: %+v, %v", deleted, err)
	}
}

func TestInspectLimaListErrors(t *testing.T) {
	for _, tc := range []struct {
		name, script, wantErr string
	}{
		{name: "empty results", script: "printf '[]\n'"},
		{name: "absence on stdout", script: "printf 'No instance matching requested name found.\n'; exit 1"},
		{name: "missing binary", wantErr: "no such file or directory"},
		{name: "timeout", wantErr: "context deadline exceeded"},
		{name: "permission denied", script: "printf 'permission denied\n' >&2; exit 1", wantErr: "permission denied"},
		{name: "silent failure", script: "exit 1", wantErr: "exit status 1"},
		{name: "mixed failure", script: "printf 'permission denied\nunmatched instances\n' >&2; exit 1", wantErr: "permission denied"},
		{name: "malformed JSON", script: "printf '{\n'", wantErr: "unexpected end of JSON input"},
		{name: "missing status", script: "printf '{}\n'", wantErr: "Lima instance status missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r := testLimaListAdapter(t, tc.script)
			ctx := context.Background()
			switch tc.name {
			case "missing binary":
				a.cfg.LimaBinary += "-missing"
			case "timeout":
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 0)
				defer cancel()
			}
			state, err := a.inspect(ctx, r)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || state.State == "absent" {
					t.Fatalf("expected %q, got %+v, %v", tc.wantErr, state, err)
				}
				return
			}
			if err != nil || state.State != "absent" || state.Ready {
				t.Fatalf("inspect = %+v, %v", state, err)
			}
		})
	}
}

func TestLifecycleCommandContractAndPersistentDisk(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	a, f, s := fixture(t)
	ctx := context.Background()
	st, e := a.Create(ctx, s)
	if e != nil || !st.Ready {
		t.Fatalf("create %+v %v", st, e)
	}
	_, e = a.Create(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, c := range f.calls {
		if strings.Contains(c, "--name") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("retry created %d VMs", count)
	}
	if _, e = a.Stop(ctx, s.ID, false); e != nil {
		t.Fatal(e)
	}
	if _, e = a.Start(ctx, s); e != nil {
		t.Fatal(e)
	}
	if e = a.DeleteCompute(ctx, s.ID); e == nil {
		t.Fatal("deleted running VM")
	}
	if st, e = a.Stop(ctx, s.ID, true); e != nil || !st.Unclean {
		t.Fatalf("force stop %+v %v", st, e)
	}
	r, _ := a.read(s.ID)
	if e = a.DeleteCompute(ctx, s.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(a.home(), "_disks", r.Disk, "data")); e != nil {
		t.Fatal("workspace was deleted")
	}
	if _, e = a.Endpoint(ctx, s.ID); e == nil {
		t.Fatal("deleted endpoint returned")
	}
}
func TestTemplateNoHostSharingAndPinsSSH(t *testing.T) {
	a, _, s := fixture(t)
	r := record{Sandbox: s, Name: "name", Disk: "work", Dir: filepath.Dir(a.recPath(s.ID)), Port: 54321}
	os.MkdirAll(r.Dir, 0700)
	os.WriteFile(filepath.Join(r.Dir, "host_key"), []byte("secret"), 0600)
	os.WriteFile(filepath.Join(r.Dir, "host_key.pub"), []byte("ssh-ed25519 abc\n"), 0600)
	os.WriteFile(filepath.Join(r.Dir, "user_key.pub"), []byte("ssh-ed25519 def\n"), 0600)
	b, e := a.template(r)
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]any
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	if v["vmType"] != "vz" || v["plain"] != true || len(v["mounts"].([]any)) != 0 {
		t.Fatal("unsafe template")
	}
	if v["propagateProxyEnv"] != false {
		t.Fatal("host proxy leaked into guest")
	}
	script := v["provision"].([]any)[1].(map[string]any)["script"].(string)
	for _, guard := range []string{`blockdev --getsize64 /dev/vdb`, `wipefs --noheadings`, `test "$fs" = ext4`, `blkid -s LABEL`, `mount -o nodev,nosuid /dev/vdb /workspace`} {
		if !strings.Contains(script, guard) {
			t.Fatalf("workspace initialization lacks %q", guard)
		}
	}
	ssh := v["ssh"].(map[string]any)
	if ssh["forwardAgent"] != false || ssh["loadDotSSHPubKeys"] != false {
		t.Fatal("host keys exposed")
	}
	if !strings.Contains(string(b), "sha256:"+s.Environment.ImageSHA256) {
		t.Fatal("image not pinned")
	}
	known, _ := os.ReadFile(filepath.Join(r.Dir, "known_hosts"))
	if string(known) != "[127.0.0.1]:54321 ssh-ed25519 abc\n" {
		t.Fatal(string(known))
	}
}
func TestInvalidRequestsCannotExecuteCommands(t *testing.T) {
	a, f, s := fixture(t)
	a.cfg.MaxVCPU = 2
	for _, mut := range []func(*protocol.Sandbox){func(s *protocol.Sandbox) { s.ID = "../escape" }, func(s *protocol.Sandbox) { s.Environment.ID = "$(touch /tmp/x)" }, func(s *protocol.Sandbox) { s.Resources.VCPU = 3 }, func(s *protocol.Sandbox) { s.Environment.Image = "http://unsafe/image" }, func(s *protocol.Sandbox) { s.Environment.ImageSHA256 = "" }} {
		copy := s
		mut(&copy)
		if _, e := a.Create(context.Background(), copy); e == nil {
			t.Fatal("invalid request accepted")
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("invalid input reached command boundary")
	}
}
func TestWrongGuestIdentityNeverReady(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	a, f, s := fixture(t)
	f.badIdentity = true
	st, e := a.Create(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	if st.Ready {
		t.Fatal("wrong identity marked ready")
	}
}
func TestInterruptedHelperUploadReconcilesExistingVM(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	a, f, s := fixture(t)
	f.helperFails = true
	if _, e := a.Create(context.Background(), s); e == nil {
		t.Fatal("upload failure hidden")
	}
	f.helperFails = false
	st, e := a.Create(context.Background(), s)
	if e != nil || !st.Ready {
		t.Fatalf("retry %+v %v", st, e)
	}
}
func TestHelperUpgradeRetainsMachineAndJournalsInterruptedIntent(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprintf("stopped=%t", stop), func(t *testing.T) {
			a, f, s := fixture(t)
			ctx := context.Background()
			if _, err := a.Create(ctx, s); err != nil {
				t.Fatal(err)
			}
			before, _ := a.read(s.ID)
			if stop {
				if _, err := a.Stop(ctx, s.ID, false); err != nil {
					t.Fatal(err)
				}
			}
			updated, _ := os.ReadFile(s.Environment.HelperPath)
			updated = append(updated, []byte("updated helper version")...)
			s.Environment.HelperPath += "-next"
			if err := os.WriteFile(s.Environment.HelperPath, updated, 0600); err != nil {
				t.Fatal(err)
			}
			f.helperFails = true
			if _, err := a.Start(ctx, s); err == nil {
				t.Fatal("interrupted upgrade was hidden")
			}
			// A new adapter after process restart must see the pending helper,
			// even though the old executable still exists and VM is running.
			a = New(a.cfg)
			if state, err := a.Inspect(ctx, s.ID); err != nil || state.Ready {
				t.Fatalf("old helper incorrectly ready: %+v %v", state, err)
			}
			f.helperFails = false
			if state, err := a.Create(ctx, s); err != nil || !state.Ready {
				t.Fatalf("retry failed: %+v %v", state, err)
			}
			after, _ := a.read(s.ID)
			if after.Name != before.Name || after.Disk != before.Disk || after.Port != before.Port ||
				after.Sandbox.Environment.HelperPath != s.Environment.HelperPath || after.HelperSHA256 == before.HelperSHA256 {
				t.Fatal("upgrade changed VM identity or lost helper intent")
			}
			count := 0
			for _, call := range f.calls {
				if strings.Contains(call, "--name") {
					count++
				}
			}
			if count != 1 {
				t.Fatal("helper retry created another VM")
			}
			oldRecord, _ := os.ReadFile(a.recPath(s.ID))
			s.Environment.HelperPath += "-invalid"
			if err := os.WriteFile(s.Environment.HelperPath, []byte("not ELF"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Start(ctx, s); err == nil {
				t.Fatal("invalid replacement helper accepted")
			}
			newRecord, _ := os.ReadFile(a.recPath(s.ID))
			if string(newRecord) != string(oldRecord) {
				t.Fatal("invalid helper changed persistent intent")
			}
		})
	}
}

func TestCorruptHelperUploadNeverBecomesReady(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("mac adapter capability")
	}
	a, f, s := fixture(t)
	f.helperCorrupt = true
	if _, err := a.Create(context.Background(), s); err == nil {
		t.Fatal("bad checksum ignored")
	}
	if state, err := a.Inspect(context.Background(), s.ID); err != nil || state.Ready {
		t.Fatalf("corrupt helper ready: %+v %v", state, err)
	}
}
func TestSeatbeltHasNoBroadINETPermission(t *testing.T) {
	p := SeatbeltPolicy(54321)
	if !strings.Contains(p, "(deny network*)") || strings.Contains(p, `"*:*")`) {
		t.Fatal("policy lacks external default deny")
	}
	if strings.Count(p, "localhost:54321") != 2 {
		t.Fatal("SSH management exceptions missing")
	}
}
