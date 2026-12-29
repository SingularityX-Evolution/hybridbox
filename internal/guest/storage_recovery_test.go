package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func fakeTypedMount(t *testing.T, script string) (typedMountOps, MountRequest, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "launcher")
	if err = os.WriteFile(binary, []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "state")
	d := &fuseplugin.Driver{Name: "juicefs", Binary: binary, MountRoot: filepath.Join(root, "data"), RuntimeDir: dir, FuseDevice: binary}
	marker := filepath.Join(root, "mounted")
	d.LookPath = func(name string) (string, error) {
		if name != "umount" {
			return "", os.ErrNotExist
		}
		return filepath.Join(root, "unmount"), nil
	}
	ops := typedMountOps{dir: dir, engine: d,
		status: func(string) (bool, bool, error) { _, err := os.Stat(marker); return err == nil, false, nil },
		probe:  func(context.Context, string, bool) error { return nil },
	}
	p := protocol.StorageProfile{ID: "data", Name: "data", Project: "p", Driver: "juicefs", JuiceFS: &protocol.JuiceFSConfig{VolumeName: "sample", MetaURLSecretRef: "meta"}}
	r := MountRequest{ID: p.ID, Target: "/data/sample", Profile: &p, PluginSecrets: map[string]map[string]string{"meta": {"VALUE": "redis://user:hidden@metadata.example/0"}}}
	return ops, r, root
}

func setFakeUnmount(t *testing.T, root string, busy bool) {
	t.Helper()
	script := "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\necho called >> attempts\n"
	if busy {
		script += "exit 1\n"
	} else {
		script += "rm -f mounted\n"
	}
	if err := os.WriteFile(filepath.Join(root, "unmount"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestStorageMountRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, script      string
		busy, ro, mounted bool
	}{
		{"never-mounted", "exit 1", false, false, false},
		{"partial", "touch ../../mounted; exit 1", false, false, true},
		{"wrong-mode", "touch ../../mounted", false, true, true},
		{"busy", "touch ../../mounted; exit 1", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, r, root := fakeTypedMount(t, tc.script)
			r.ReadOnly = tc.ro
			setFakeUnmount(t, root, tc.busy)
			reply := ops.handle(t.Context(), "mount", r)
			if !strings.Contains(reply.Error, "no temporary credentials retained") || reply.ErrorCode != protocol.StorageMountFailed || strings.Contains(reply.Error, "hidden") ||
				strings.Contains(reply.Error, "incomplete") != tc.busy || len(r.PluginSecrets["meta"]) != 0 {
				t.Fatal(reply)
			}
			_, err := os.Stat(filepath.Join(root, "attempts"))
			if (err == nil) != tc.mounted {
				t.Fatal("wrong rollback decision")
			}
			entries, err := os.ReadDir(ops.dir)
			if !tc.busy {
				if !os.IsNotExist(err) {
					t.Fatal("stale runtime after rollback")
				}
				return
			}
			if err != nil || len(entries) != 1 || entries[0].Name() != "mount.json" {
				t.Fatal("expected only an ownership record", err)
			}
			raw, err := os.ReadFile(filepath.Join(ops.dir, "mount.json"))
			if err != nil || bytes.Contains(raw, []byte("hidden")) || bytes.Contains(raw, []byte("plugin_secrets")) {
				t.Fatal("credential retained")
			}
			// Rebuild the driver as a fresh SSH helper would, without claims.
			setFakeUnmount(t, root, false)
			ops.engine = &fuseplugin.Driver{MountRoot: ops.engine.MountRoot, LookPath: ops.engine.LookPath}
			r.PluginSecrets = nil
			for range 2 {
				if reply = ops.handle(t.Context(), "unmount", r); reply.Error != "" {
					t.Fatal(reply)
				}
			}
			if _, err = os.Stat(ops.dir); !os.IsNotExist(err) {
				t.Fatal("record not retired")
			}
		})
	}
}

func TestStorageWorkloadMode(t *testing.T) {
	for _, ro := range []bool{false, true} {
		for _, visible := range []bool{false, true} {
			for _, writable := range []bool{false, true} {
				probe := func(_ context.Context, bin string, args ...string) error {
					if bin != "/usr/sbin/runuser" || !reflect.DeepEqual(args[:4], []string{"-u", "sbx", "--", "/usr/bin/test"}) {
						t.Fatal("incorrect workload identity")
					}
					if !visible || args[len(args)-2] == "-w" && (args[4] == "!") == writable {
						return os.ErrPermission
					}
					return nil
				}
				if ok := workloadAccess(t.Context(), "/data/share", ro, probe) == nil; ok != (visible && ro != writable) {
					t.Fatal("wrong workload access mode")
				}
			}
		}
	}
	for _, fs := range []string{"fuse", "fuseblk", "fuse.other", "fuse.juicefs", "ext4"} {
		line := "31 20 0:42 / /data/share ro - " + fs + " volume ro\n"
		for _, typed := range []bool{false, true} {
			ok, ro, err := parseStorageMountInfo(strings.NewReader(line), "/data/share", typed)
			if (err == nil && ok && ro) != (fs == "fuse.juicefs" || typed && fs == "fuse.other") {
				t.Fatalf("wrong type accepted %s", fs)
			}
		}
	}
}

func TestStorageSSHReplyDiagnostics(t *testing.T) {
	for _, action := range []string{"mount", "mount-health", "storage-plugin-ready"} {
		input, _ := json.Marshal(Request{Action: action, StoragePlugin: "unsupported", Mount: &MountRequest{ID: "bad", Target: "/outside"}})
		var out bytes.Buffer
		if err := ServeHelper(t.Context(), bytes.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		r, err := decodeHelperReply(out.Bytes())
		var d *protocol.StorageDiagnostic
		if !errors.As(err, &d) || !protocol.ValidStorageErrorCode(r.ErrorCode) || d.Code != r.ErrorCode {
			t.Fatal("lost structured error", action)
		}
	}
	var out bytes.Buffer
	if err := InstallStoragePluginHelper("unknown", bytes.NewReader(nil), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeHelperReply(out.Bytes()); protocol.StorageErrorCode(err, "") != protocol.StorageInstallFailed {
		t.Fatal("install diagnostic missing")
	}
	for _, code := range []string{"", "foreign-code"} {
		raw, _ := json.Marshal(Reply{ErrorCode: code, Error: "legacy failure"})
		r, err := decodeHelperReply(raw)
		if err == nil || err.Error() != "legacy failure" || r.ErrorCode != "" {
			t.Fatal("invalid legacy handling")
		}
	}
}

func TestStoragePrivateAdapterLaunch(t *testing.T) {
	dir := t.TempDir()
	cmd := scopedAdapter(dir)(t.Context(), dir, "/bin/example", []string{"mount", "--store", "sample", "/data/share"})
	args := strings.Join(cmd.Args, " ")
	for _, want := range []string{"--expand-environment=no", "Type=forking", "BindReadOnlyPaths=" + dir + "/hosts:/etc/hosts", "-- /bin/example mount --store sample /data/share"} {
		if !strings.Contains(args, want) {
			t.Fatal("missing private launch option", want)
		}
	}
	ops, r, root := fakeTypedMount(t, "touch ../../mounted")
	setFakeUnmount(t, root, false)
	r.Network = []EndpointMapping{{Hostname: "metadata.example", Port: 6379, LoopbackIP: "127.80.0.1", ReversePort: 42000}}
	var events []string
	ops.network = func(context.Context, string, []EndpointMapping) error { events = append(events, "network"); return nil }
	ops.stop = func(_ context.Context, unit string) error { events = append(events, unit); return nil }
	ops.publish = func(context.Context, string, string, bool) (bool, error) {
		events = append(events, "publish")
		return true, nil
	}
	ops.engine.Command = func(ctx context.Context, dir, bin string, args []string) *exec.Cmd {
		events = append(events, "launch")
		return exec.CommandContext(ctx, bin, args...)
	}
	if got := ops.handle(t.Context(), "mount", r); !got.Mounted {
		t.Fatal(got)
	}
	r.PluginSecrets = nil
	r.Network[0].ReversePort++
	if got := ops.handle(t.Context(), "mount-health", r); !got.Mounted {
		t.Fatal(got)
	}
	r.Network[0].Port++
	if got := ops.handle(t.Context(), "mount-health", r); got.ErrorCode != protocol.StorageNetworkUnapproved {
		t.Fatal("changed endpoint accepted")
	}
	r.Network = nil
	if got := ops.handle(t.Context(), "unmount", r); got.Error != "" {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(events, []string{"network", "launch", "publish", "network", typedUnit(ops.dir), networkUnit(ops.dir)}) {
		t.Fatal(events)
	}
}

func TestStorageNetworkRollback(t *testing.T) {
	ops, r, root := fakeTypedMount(t, "touch ../../mounted")
	setFakeUnmount(t, root, false)
	r.Network = []EndpointMapping{{Hostname: "metadata.example", Port: 6379, LoopbackIP: "127.80.0.1", ReversePort: 42000}}
	ops.network = func(context.Context, string, []EndpointMapping) error { return nil }
	ops.publish = func(context.Context, string, string, bool) (bool, error) { return false, os.ErrPermission }
	var stopped []string
	ops.stop = func(_ context.Context, unit string) error { stopped = append(stopped, unit); return nil }
	got := ops.handle(t.Context(), "mount", r)
	if got.ErrorCode != protocol.StorageMountFailed || !reflect.DeepEqual(stopped, []string{typedUnit(ops.dir), networkUnit(ops.dir)}) {
		t.Fatalf("rollback: %v %v", got, stopped)
	}
	if _, err := os.Stat(ops.dir); !os.IsNotExist(err) {
		t.Fatal("rollback left private runtime")
	}
}

func TestStorageUnprivilegedWorkloadSmoke(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged workload identity")
	}
	target := t.TempDir()
	sample := filepath.Join(target, "sample")
	if err := os.WriteFile(sample, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(target, 0700)
	// Run the actual access predicates as the unprivileged test user.
	run := func(ctx context.Context, _ string, args ...string) error {
		if args[1] != "sbx" {
			t.Fatal("expected workload user")
		}
		return exec.CommandContext(ctx, "test", args[4:]...).Run()
	}
	for _, ro := range []bool{false, true} {
		if ro {
			if err := os.Chmod(target, 0500); err != nil {
				t.Fatal(err)
			}
		}
		if err := workloadAccess(t.Context(), target, ro, run); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(sample); err != nil || string(b) != "ok" {
			t.Fatal("workload cannot read")
		}
		f, err := os.CreateTemp(target, "write-")
		if err == nil {
			f.Close()
		}
		if (err == nil) == ro {
			t.Fatal("unexpected workload write result")
		}
	}
}
