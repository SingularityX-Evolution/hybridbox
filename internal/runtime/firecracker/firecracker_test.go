package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestStoppedResizeChecksDisksAndPreservesRestartInvariant(t *testing.T) {
	ctx := context.Background()
	original := upgradeFixture(t)
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), Firecracker: "/usr/sbin/firecracker", MaxVMs: 2}}
	rec := fcRecord{Sandbox: original, Name: runtimeutil.ShortID("s", original.ID)}
	if err := h.save(rec); err != nil {
		t.Fatal(err)
	}
	target := protocol.VMSizing{VCPU: 1, MemoryMiB: 1536}
	req := Request{Action: "resize", ID: original.ID, Sandbox: original, Resize: &target}
	if _, err := h.resizeStopped(ctx, rec, req); !errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("missing disks accepted: %v", err)
	}
	root := h.root(rec)
	work := filepath.Join(h.Config.StateDir, "workdisks", original.WorkDiskID+".ext4")
	for _, path := range []string{filepath.Join(root, "rootfs.ext4"), work} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(work, filepath.Join(root, "workspace.ext4")); err != nil {
		t.Fatal(err)
	}
	req.RecoveryOnly = true
	if _, err := h.resizeStopped(ctx, rec, req); !errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("recovery-only command started a new resize: %v", err)
	}
	req.RecoveryOnly = false
	if _, err := h.resizeStopped(ctx, rec, req); err != nil {
		t.Fatal(err)
	}
	after, err := h.read(original.ID)
	if err != nil || after.Sandbox.Resources != target.Apply(original.Resources) || after.Sandbox.WorkDiskID != original.WorkDiskID {
		t.Fatalf("unexpected record: %+v, %v", after, err)
	}
	req.RecoveryOnly = true
	if _, err := h.resizeStopped(ctx, after, req); err != nil {
		t.Fatalf("committed resize did not replay: %v", err)
	}
	if _, err := h.prepareHelperUpdate(after, Request{Sandbox: original, HelperSHA256: strings.Repeat("b", 64)}); err == nil {
		t.Fatal("restart accepted superseded sizing")
	}
	for _, path := range []string{filepath.Join(root, "rootfs.ext4"), work} {
		if data, err := os.ReadFile(path); err != nil || string(data) != path {
			t.Fatalf("resize changed disk %s: %v", path, err)
		}
	}
}

func approvedSandbox(t *testing.T) protocol.Sandbox {
	t.Helper()
	// create checks root-owned image inputs before checking disk assignments.
	// A system executable is only a read-only ownership/checksum fixture here;
	// no boot, image conversion, root command, or KVM operation is performed.
	image, err := filepath.EvalSymlinks("/usr/bin/true")
	if err != nil {
		t.Fatal("root-owned read-only fixture unavailable", err)
	}
	if err = SecurePath(image); err != nil {
		t.Fatal("root-owned read-only fixture is not secure", err)
	}
	imageBytes, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	s := upgradeFixture(t)
	s.Environment.Arch = runtime.GOARCH
	s.Environment.Image, s.Environment.Kernel = image, image
	s.Environment.ImageSHA256, s.Environment.KernelSHA256 = ImageDigest(imageBytes), ImageDigest(imageBytes)
	return s
}

func TestWorkspaceSingleWriterRejectsAnotherSandboxWithoutMutation(t *testing.T) {
	owner := approvedSandbox(t)
	for _, kind := range []string{"assigned", "deleted-other-owner", "deleted-other-project"} {
		t.Run(kind, func(t *testing.T) {
			commands := &runner{}
			h := Helper{Config: HostConfig{StateDir: filepath.Join(t.TempDir(), "state"), ImageDir: filepath.Dir(owner.Environment.Image), MaxVMs: 2}, Run: commands}
			var reservation launchReservation
			defer reservation.release()
			record, err := h.create(context.Background(), owner, &reservation)
			if err != nil {
				t.Fatal("initial owned sandbox record", err)
			}
			if strings.HasPrefix(kind, "deleted-") {
				record.Deleted = true
				if err = h.save(record); err != nil {
					t.Fatal(err)
				}
			}
			disk := filepath.Join(h.Config.StateDir, "workdisks", owner.WorkDiskID+".ext4")
			if err = os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
				t.Fatal(err)
			}
			originalData := []byte("existing workspace writes must remain unchanged")
			if err = os.WriteFile(disk, originalData, 0600); err != nil {
				t.Fatal(err)
			}
			beforeDisk, err := os.Stat(disk)
			if err != nil {
				t.Fatal(err)
			}
			recordPath := filepath.Join(h.dir(owner.ID), "record.json")
			beforeRecord, err := os.ReadFile(recordPath)
			if err != nil {
				t.Fatal(err)
			}
			other := owner
			other.ID, other.Name = "s-other", "another-sandbox"
			if kind == "deleted-other-owner" {
				other.Owner = "another-owner"
			}
			if kind == "deleted-other-project" {
				other.Project = "another-project"
			}
			if _, err = h.create(context.Background(), other, &launchReservation{}); err == nil || !strings.Contains(err.Error(), "workspace already assigned") {
				t.Fatalf("same work disk was not rejected by ownership guard: %v", err)
			}
			if _, err = os.Stat(h.dir(other.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected sandbox wrote an instance directory: %v", err)
			}
			if len(commands.calls) != 0 {
				t.Fatal("rejected request reached disk/network/process commands", commands.calls)
			}
			afterDisk, err := os.Stat(disk)
			if err != nil || !os.SameFile(beforeDisk, afterDisk) {
				t.Fatal("rejection removed or replaced the retained work disk", err)
			}
			afterData, err := os.ReadFile(disk)
			if err != nil || !bytes.Equal(originalData, afterData) {
				t.Fatal("rejection modified the retained work disk", err)
			}
			afterRecord, err := os.ReadFile(recordPath)
			if err != nil || !bytes.Equal(beforeRecord, afterRecord) {
				t.Fatal("rejection modified the disk owner's record", err)
			}
		})
	}
}

type diskRunner struct {
	files   map[string][]byte
	formats int
}

func (d *diskRunner) Run(_ context.Context, _ []string, _ []byte, bin string, args ...string) ([]byte, error) {
	if bin == "mkfs.ext4" {
		if !strings.Contains(strings.Join(args, " "), "-E nodiscard") {
			return nil, errors.New("workspace format would release allocated extents")
		}
		d.formats++
		return nil, nil
	}
	if bin != "debugfs" {
		return nil, errors.New("unexpected disk command")
	}
	var command string
	for i, a := range args {
		if a == "-R" {
			command = args[i+1]
		}
	}
	tokens := strings.Fields(command)
	switch tokens[0] {
	case "write":
		data, e := os.ReadFile(tokens[1])
		if e != nil {
			return nil, e
		}
		d.files[tokens[2]] = data
	case "cat":
		return d.files[tokens[1]], nil
	case "rm":
		delete(d.files, tokens[1])
	case "set_inode_field":
	default:
		return nil, errors.New("unexpected debugfs operation")
	}
	return nil, nil
}

func TestPersistentDiskPreparationAndDeleteContract(t *testing.T) {
	d := &diskRunner{files: map[string][]byte{}}
	dir := t.TempDir()
	var reservations []string
	h := Helper{Config: HostConfig{StateDir: filepath.Join(dir, "state"), Firecracker: "/usr/local/bin/firecracker", UID: os.Getuid(), GID: os.Getgid()}, Run: d, reserveDisk: func(f *os.File, size int64) error {
		reservations = append(reservations, filepath.Base(f.Name()))
		return f.Truncate(size)
	}}
	rootfs, kernel := filepath.Join(dir, "rootfs-input"), filepath.Join(dir, "kernel-input")
	os.WriteFile(rootfs, []byte("root image fixture"), 0600)
	os.WriteFile(kernel, []byte("kernel fixture"), 0600)
	r := fcRecord{Name: "sabc", Sandbox: protocol.Sandbox{ID: "sb-one", WorkDiskID: "work-one", Resources: protocol.Resources{DiskGiB: 1}, Environment: protocol.Environment{Image: rootfs, Kernel: kernel, KernelSHA256: ImageDigest([]byte("kernel fixture"))}}}
	if e := os.MkdirAll(h.dir(r.Sandbox.ID), 0700); e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{"host_key", "host_key.pub", "user_key.pub"} {
		os.WriteFile(filepath.Join(h.dir(r.Sandbox.ID), key), []byte(key+" fixture"), 0600)
	}
	if e := h.prepareDisks(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	work := filepath.Join(h.Config.StateDir, "workdisks", "work-one.ext4")
	original, _ := os.Stat(work)
	linked, _ := os.Stat(filepath.Join(h.root(r), "workspace.ext4"))
	if !os.SameFile(original, linked) {
		t.Fatal("jail workspace must reference the retained disk")
	}
	f, e := os.OpenFile(work, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	_, _ = f.WriteAt([]byte("retained write"), 4096)
	f.Close()
	if e = h.prepareDisks(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if strings.Join(reservations, ",") != "prepared-rootfs.partial,work-one.ext4.partial,rootfs.ext4,work-one.ext4" {
		t.Fatal("both new and retained drives require preallocation", reservations)
	}
	if d.formats != 1 {
		t.Fatal("retry reformatted workspace")
	}
	if e = h.delete(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(work); e != nil {
		t.Fatal("delete removed retained workspace", e)
	}
	if _, e = os.Stat(h.root(r)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("compute was not removed")
	}
	if e = runtimeutil.VerifyFile(filepath.Join(h.dir(r.Sandbox.ID), "sandbox-id"), ImageDigest([]byte("sb-one\n"))); e != nil {
		t.Fatal("sandbox identity preparation failed", e)
	}
}

type runner struct {
	calls   []string
	request Request
	failAt  int
}

func (r *runner) Run(ctx context.Context, env []string, in []byte, bin string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, bin+" "+strings.Join(args, " "))
	if r.failAt > 0 && len(r.calls) == r.failAt {
		return nil, errors.New("injected command failure")
	}
	if bin == "sudo" {
		if e := json.Unmarshal(in, &r.request); e != nil {
			return nil, e
		}
		return json.Marshal(Response{State: protocol.RuntimeState{ID: r.request.ID, State: "stopped"}})
	}
	return nil, nil
}
func TestHelperCommandHasNoUntrustedArgs(t *testing.T) {
	r := &runner{}
	a := New(Config{Runner: r})
	_, e := a.Stop(context.Background(), "sb-one", true)
	if e != nil {
		t.Fatal(e)
	}
	if r.calls[0] != "sudo -n /usr/local/libexec/sbx-host-helper" || r.request.Action != "stop" || !r.request.Force {
		t.Fatalf("%v %+v", r.calls, r.request)
	}
}
func TestJailerProcessIDUsesExactArgumentTokens(t *testing.T) {
	for _, cmd := range []string{"/firecracker\x00--id\x00sb-one\x00", "/firecracker\x00--id=sb-one\x00"} {
		if !processHasID([]byte(cmd), "sb-one") {
			t.Fatal("official jailer argument form rejected", cmd)
		}
	}
	for _, cmd := range []string{"/firecracker\x00--id\x00sb-other\x00", "/fake--id=sb-one\x00", "/firecracker\x00--id=sb-one-extra\x00"} {
		if processHasID([]byte(cmd), "sb-one") {
			t.Fatal("nonmatching process accepted", cmd)
		}
	}
}
func TestOfficialFirecrackerStates(t *testing.T) {
	for wire, want := range map[string]string{"Not started": "notstarted", "Running": "running", "Paused": "paused", "future-state": "unknown"} {
		if got := normalizeVMMState(wire); got != want {
			t.Fatalf("%q: %q != %q", wire, got, want)
		}
	}
}
func TestRestartResetsJailerArtifactsButRetainsDisks(t *testing.T) {
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), Firecracker: "/usr/local/bin/firecracker"}}
	r := fcRecord{Name: "sabc", Sandbox: protocol.Sandbox{ID: "sb-one"}}
	root := h.root(r)
	if e := os.MkdirAll(filepath.Join(root, "dev"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"rootfs.ext4", "workspace.ext4", "vmlinux", "firecracker", "api.sock", "seccomp.bpf"} {
		if e := os.WriteFile(filepath.Join(root, name), []byte("owned"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := h.resetJailArtifacts(r); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"rootfs.ext4", "workspace.ext4", "vmlinux"} {
		if _, e := os.Stat(filepath.Join(root, name)); e != nil {
			t.Fatal("persistent disk removed", name, e)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "seccomp.bpf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old seccomp filter survived restart", err)
	}
	if e := os.WriteFile(filepath.Join(root, "firecracker.pid"), []byte("malformed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := h.resetJailArtifacts(r); e == nil {
		t.Fatal("uncertain PID ownership permitted cleanup")
	}
}

func checkDriveIDs(next http.Handler) http.Handler {
	valid := regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/drives/"); ok && !valid.MatchString(id) {
			http.Error(w, "invalid Firecracker drive ID", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestUnixAPIStatusAndBody(t *testing.T) {
	dir, e := os.MkdirTemp("/tmp", "sbx-api-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "api.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "denied", 400)
			return
		}
		if r.Method != "PUT" {
			t.Error("wrong method")
		}
		var v map[string]any
		if e := json.NewDecoder(r.Body).Decode(&v); e != nil {
			t.Error(e)
		}
		if id, drive := strings.CutPrefix(r.URL.Path, "/drives/"); drive {
			if v["drive_id"] != id {
				t.Error("drive ID does not match API path", v)
			}
		} else if v["action_type"] != "InstanceStart" {
			t.Error(v)
		}
		w.WriteHeader(204)
	})
	server := &http.Server{Handler: checkDriveIDs(handler)}
	go server.Serve(l)
	defer server.Close()
	drive := (&Helper{}).dataCall()
	if err := API(t.Context(), socket, "PUT", drive.path, drive.body, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"bds-data", "bad.id", ""} {
		err := API(t.Context(), socket, "PUT", "/drives/"+id, map[string]string{"drive_id": id}, nil)
		if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
			t.Fatalf("invalid drive ID %q: %v", id, err)
		}
	}
	if e = API(context.Background(), socket, "PUT", "/actions", map[string]string{"action_type": "InstanceStart"}, nil); e != nil {
		t.Fatal(e)
	}
	if e = API(context.Background(), socket, "PUT", "/bad", nil, nil); e == nil || !strings.Contains(e.Error(), "400") {
		t.Fatal("HTTP error hidden", e)
	}
}
func TestNetworkSetupRollbackDoesNotTouchForeignNamespace(t *testing.T) {
	r := &runner{failAt: 1}
	h := Helper{Config: HostConfig{StateDir: t.TempDir(), UID: 1001}, Run: r}
	rec := fcRecord{Sandbox: protocol.Sandbox{ID: "sb-one"}, Name: "sabc"}
	if e := h.setupNetwork(context.Background(), rec); e == nil {
		t.Fatal("failure hidden")
	}
	if len(r.calls) != 1 {
		t.Fatal("cleaned preexisting foreign namespace", r.calls)
	}
	r = &runner{failAt: 2}
	h.Run = r
	if e := h.setupNetwork(context.Background(), rec); e == nil {
		t.Fatal("foreign interface collision hidden")
	}
	if strings.Contains(strings.Join(r.calls, "\n"), "ip link delete") {
		t.Fatal("rollback deleted an interface it did not create", r.calls)
	}
	r = &runner{failAt: 4}
	h.Run = r
	if e := h.setupNetwork(context.Background(), rec); e == nil {
		t.Fatal("failure hidden")
	}
	if !strings.Contains(strings.Join(r.calls, "\n"), "ip netns delete sabc") {
		t.Fatal("owned partial network not cleaned")
	}
}
func TestNetworkPolicyClosesGuestEgress(t *testing.T) {
	p := NetworkPolicy()
	for _, needle := range []string{"chain input", "chain output", "chain forward", "policy drop", `iifname "uplink" oifname "tap0"`, "tcp dport 22", "ct state established,related"} {
		if !strings.Contains(p, needle) {
			t.Fatal(needle)
		}
	}
	if strings.Contains(p, "masquerade") {
		t.Fatal("unrestricted outbound NAT")
	}
	host, peer, iface := networkNames("s12345")
	if host == peer || !strings.HasPrefix(host, "169.254.") || len(iface) > 15 {
		t.Fatal(host, peer, iface)
	}
}
func TestImagesMustRemainInsideApprovedRoot(t *testing.T) {
	h := Helper{Config: HostConfig{ImageDir: "/var/lib/hybridbox/images"}}
	if e := h.approvedImage("/etc/shadow", strings.Repeat("a", 64)); e == nil || !strings.Contains(e.Error(), "image_dir") {
		t.Fatal("outside image accepted", e)
	}
}

func TestJailRootVerificationUsesFileIdentityAndExactProcessID(t *testing.T) {
	jail := t.TempDir()
	proc := t.TempDir()
	alias := filepath.Join(t.TempDir(), "namespace-root")
	if err := os.Symlink(jail, alias); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(proc, "root")
	if err := os.Symlink(alias, link); err != nil {
		t.Fatal(err)
	}
	cmdline := filepath.Join(proc, "cmdline")
	if err := os.WriteFile(cmdline, []byte("/firecracker\x00--id\x00s-owned\x00"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyJailProcess(proc, jail, "s-owned"); err != nil {
		t.Fatalf("different proc root path to the same jail rejected: %v", err)
	}
	if err := verifyJailProcess(proc, t.TempDir(), "s-owned"); err == nil {
		t.Fatal("different jail accepted")
	}
	if err := verifyJailProcess(proc, alias, "s-owned"); err == nil {
		t.Fatal("symlink accepted as the registered jail")
	}
	if err := verifyJailProcess(proc, jail, "s-other"); err == nil {
		t.Fatal("different sandbox command line accepted")
	}
	if err := os.Remove(cmdline); err != nil {
		t.Fatal(err)
	}
	if err := verifyJailProcess(proc, jail, "s-owned"); err == nil {
		t.Fatal("process accepted without command-line proof")
	}
}

func TestTunnelWithoutHostRouting(t *testing.T) {
	for _, mode := range []protocol.EgressMode{protocol.EgressModeCreator, protocol.EgressModeRelay} {
		p := &protocol.NetworkPolicy{EgressMode: mode, EgressNodeID: "exit", ProxyPublicWeb: true}
		if mode == protocol.EgressModeRelay {
			p.EgressProfileID = "egp-example"
		}
		if err := (&Helper{}).validateNetwork(p); err != nil {
			t.Fatal(err)
		}
		offline := &protocol.NetworkPolicy{EgressMode: protocol.EgressModeDisabled}
		if routedPolicy(p) || strings.Contains(namespaceRules(p)+rootRules("test", "veth", "peer", p), "masquerade") || namespaceRules(p) != namespaceRules(offline) || rootRules("test", "veth", "peer", p) != rootRules("test", "veth", "peer", offline) {
			t.Fatal("tunnel changed host or namespace firewall")
		}
	}
}
