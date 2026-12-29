//go:build linux || darwin

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestProtocolRejectsAmbiguity(t *testing.T) {
	args := "hbx-fuse-layerfs mount --store store --dsn-file /private/dsn --read-only /data/data"
	if _, ok := parse(strings.Fields(args)); !ok {
		t.Fatal("valid vector rejected")
	}
	for _, change := range [][2]string{
		{"hbx-fuse-layerfs", "layerfs"}, {"mount", "create"}, {"--store store", ""}, {"--store store", "--store store --store other"},
		{"--store store", "--store -x"}, {"--dsn-file /private/dsn", "--dsn-file relative"}, {"--read-only", "--read-only --read-only"},
		{"--read-only", "--access-key-file /private/key"}, {"--read-only", "--other"}, {"--read-only", "--read-only --branch main"},
		{"/data/data", "/data/../etc"}, {"/data/data", "/data/nested/data"}, {"/data/data", "/tmp/data"},
	} {
		if _, ok := parse(strings.Fields(strings.Replace(args, change[0], change[1], 1))); ok {
			t.Errorf("accepted %q", change)
		}
	}
	ssh := "hbx-fuse-sshfs mount --host example.org --port 22 --user alice --remote-path / --strict-host-key-checking=yes --identity-file /key --known-hosts-file /hosts /data/data"
	for _, change := range [][2]string{{"=yes", "=no"}, {"--known-hosts-file /hosts", ""}, {"--port 22", "--port 0"}, {"--port 22", "--port 65536"}, {"/hosts", "/hosts --host-key-fingerprint invalid"}} {
		if _, ok := parse(strings.Fields(strings.Replace(ssh, change[0], change[1], 1))); ok {
			t.Errorf("accepted %q", change)
		}
	}
}

func TestCredentialBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "value")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "nul\x00", strings.Repeat("v", maxSecret+1)} {
		write(bad)
		if _, err := readSecret(path); err == nil {
			t.Fatal("accepted malformed value")
		}
	}
	write("line1\nline2\n")
	if got, err := readSecret(path); err != nil || string(got) != "line1\nline2\n" {
		t.Fatal("raw bytes changed")
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{link, dir} {
		if _, err := readSecret(unsafe); err == nil {
			t.Fatal("unsafe type")
		}
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecret(path); err == nil {
		t.Fatal("loose mode")
	}
}

type toolInfo struct {
	os.FileInfo
	stat *syscall.Stat_t
}

func (i toolInfo) Sys() any { return i.stat }

func TestToolOwnershipAndStreams(t *testing.T) {
	const search = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	if toolPath != search {
		t.Fatal("unexpected tool search path")
	}
	t.Cleanup(func() { toolPath = search })
	toolPath = t.TempDir()
	path := filepath.Join(toolPath, "tool")
	if err := os.WriteFile(path, nil, 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !trustedTool(info) || !trustedTool(toolInfo{info, &syscall.Stat_t{Uid: 0}}) ||
		trustedTool(toolInfo{info, &syscall.Stat_t{Uid: uint32(os.Geteuid()) + 1}}) || trustedTool(toolInfo{info, nil}) {
		t.Fatal("unexpected executable ownership decision")
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	cmd := (launcher{null: null}).command(t.Context(), "tool")
	if cmd == nil || cmd.Stdin != null || cmd.Stdout != null || cmd.Stderr != null {
		t.Fatal("child streams must explicitly share the null descriptor")
	}
}

const namespaceMount = "40 25 0:4 net:[4026531840] /run/netns/x rw - nsfs  rw\n"

func TestMountSourceMayBeEmpty(t *testing.T) {
	original := mountTable
	t.Cleanup(func() { mountTable = original })
	mountTable = filepath.Join(t.TempDir(), "mountinfo")
	r := request{target: "/data/demo"}
	for _, right := range []string{"fuse.demo  rw", "fuse.demo rw", "fuse.demo source rw extra", " source rw", "fuse.demo source "} {
		line := namespaceMount + "1 0 1:1 / /data/demo rw - " + right + "\n"
		if err := os.WriteFile(mountTable, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		mounted, ok := r.status()
		if ok != (right == "fuse.demo  rw") || ok && !mounted {
			t.Errorf("unexpected mount status for %q: %t, %t", right, mounted, ok)
		}
	}
}

const fixture = `
import json, os, pathlib, stat, sys, time
root = pathlib.Path(__file__).parent
tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
for fd in range(3):
    if fd == 1 and tool == 'ssh-keyscan':
        continue
    assert os.fstat(fd).st_rdev == os.stat(os.devnull).st_rdev
assert not sys.stdin.read()
os.write(2, b"fixture-stderr\n")
if tool != 'ssh-keyscan':
    os.write(1, b"fixture-stdout\n")
if tool == 'runuser':
    with (root / "access").open("a") as f:
        print(" ".join(args), file=f)
    sys.exit(int((root / "deny").exists()))
if tool == 'ssh-keyscan':
    assert args == ["-T", "5", "-p", "2222", "files.example"]
    print("untrusted.example ssh-ed25519 cHVibGljLWtleQ==")
    sys.exit(0)
assert os.getcwd() == "/" and os.getsid(0) == os.getpid()
assert os.environ['HOME'] == '/' and os.environ['PATH'] == str(root)
assert "SSH_AUTH_SOCK" not in os.environ
assert "fixture-" not in str(args) + str(os.environ)
staged = []
for i, arg in enumerate(args):
    if i and args[i-1].startswith("--") and args[i-1].endswith("-file"):
        path = pathlib.Path(arg)
    elif arg.startswith(("passwd_file=", "IdentityFile=", "UserKnownHostsFile=")):
        path = pathlib.Path(arg.split("=",1)[1])
    elif i and args[i-1] == "-F":
        path = pathlib.Path(arg)
    else:
        continue
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not path.is_symlink() and path.parent.name.startswith("adapter-")
    value = path.read_text()
    if path.name in ("identity", "known_hosts"):
        assert value.endswith("\n")
    expected = {"dsn-file":"fixture-dsn","meta-url-file":"fixture-url",
        "access-key-file":"fixture-id","secret-key-file":"fixture-key",
        "identity":"fixture-private\n","passwd":"bucket:fixture-id:fixture-key\n"}
    if path.name == "ssh_config":
        for line in ["ForwardAgent no","ForwardX11 no","ClearAllForwardings yes","GlobalKnownHostsFile /dev/null","IdentitiesOnly yes","IdentityAgent none"]:
            assert line in value.splitlines()
    elif path.name == "known_hosts":
        assert value == ("[files.example]:2222 ssh-ed25519 cHVibGljLWtleQ==\n" if (root / "pin").exists() else "fixture-known\n")
    else:
        assert value == expected[path.name]
    staged.append(str(path))
    args[i] = arg.replace(str(path.parent), "STAGE")
(root / "proof").write_text(json.dumps(dict(args=args, staged=staged, pid=os.getpid())))
if (root / "fail").exists():
    sys.exit(9)
mode = 'ro' if 'ro' in args and not (root / "wrong").exists() else 'rw'
temp = root / "table-new"
temp.write_text((root / "table").read_text() + "1 0 1:1 / "+str(root / "data" / "demo")+" "+mode+" - fuse."+tool+" device rw\n")
temp.replace(root / "table")
time.sleep(20)
`

func TestDriverToAdapter(t *testing.T) {
	// Compile the real entry point. Only the three fixed system paths differ.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(root, name) }
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-ldflags", "-X main.toolPath="+root+" -X main.mountTable="+path("table")+" -X main.dataRoot="+path("data"), "-o", path("adapter"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %s %v", out, err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put("table", "")
	put("fuse", "")
	for _, tool := range []string{"ssh-keyscan", "runuser", "layerfs", "juicefs", "sshfs", "ossfs"} {
		put(tool, "#!"+python+"\n"+fixture)
		if _, ok := layouts["hbx-fuse-"+tool]; ok {
			if err := os.Link(path("adapter"), path("hbx-fuse-"+tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
	pin := sha256.Sum256([]byte("public-key"))
	target := path("data/demo")
	sshArgs := "alice@files.example:/share " + target + " -f -p 2222 -F STAGE/ssh_config -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentityFile=STAGE/identity -o UserKnownHostsFile=STAGE/known_hosts -o allow_other -o ro"
	for _, tc := range []struct{ driver, mode, want string }{
		{"layerfs", "", "mount --foreground --store store --dsn-file STAGE/dsn-file --branch main --endpoint https://objects.example --bucket bucket --access-key-file STAGE/access-key-file --secret-key-file STAGE/secret-key-file --read-only -o allow_other -o ro " + target},
		{"juicefs", "", "mount --foreground --volume volume --meta-url-file STAGE/meta-url-file --storage s3 --endpoint https://objects.example --bucket bucket --access-key-file STAGE/access-key-file --secret-key-file STAGE/secret-key-file --read-only -o allow_other -o ro " + target},
		{"sshfs", "", sshArgs}, {"sshfs", "pin", sshArgs},
		{"ossfs", "", "bucket:/team " + target + " -f -o url=https://objects.example -o passwd_file=STAGE/passwd -o sigv4 -o region=region -o use_path_request_style -o allow_other -o ro"},
		{"ossfs", "writable", "bucket:/team " + target + " -f -o url=https://objects.example -o passwd_file=STAGE/passwd -o sigv4 -o region=region -o use_path_request_style -o allow_other"},
		{"sshfs", "mismatch", ""}, {"juicefs", "fail", ""}, {"layerfs", "deny", ""}, {"ossfs", "wrong", ""},
	} {
		t.Run(strings.TrimSuffix(tc.driver+"-"+tc.mode, "-"), func(t *testing.T) {
			put("table", namespaceMount)
			put("access", "")
			os.Remove(path("proof"))
			if tc.mode != "" {
				put(tc.mode, "")
				defer os.Remove(path(tc.mode))
			}
			d := fuseplugin.Driver{Name: tc.driver, Binary: path("hbx-fuse-" + tc.driver), MountRoot: path("data"), RuntimeDir: path("private"), FuseDevice: path("fuse")}
			p := protocol.StorageProfile{ID: "demo", Name: "demo", Project: "project", Driver: tc.driver, ReadOnly: tc.driver == "layerfs"}
			switch tc.driver {
			case "layerfs":
				p.LayerFS = &protocol.LayerFSConfig{StoreName: "store", StoreDSNSecretRef: "dsn", Branch: "main", Endpoint: "https://objects.example", Bucket: "bucket", AccessKeySecretRef: "id", SecretKeySecretRef: "key"}
			case "juicefs":
				p.JuiceFS = &protocol.JuiceFSConfig{VolumeName: "volume", MetaURLSecretRef: "url", StorageType: "s3", Endpoint: "https://objects.example", Bucket: "bucket", AccessKeySecretRef: "id", SecretKeySecretRef: "key"}
			case "sshfs":
				p.SSHFS = &protocol.SSHFSConfig{User: "alice", Host: "files.example", RemotePath: "/share", Port: 2222, PrivateKeySecretRef: "private", KnownHostsSecretRef: "known"}
				if tc.mode != "" {
					p.SSHFS.KnownHostsSecretRef = ""
					fp := pin
					if tc.mode == "mismatch" {
						fp[0] ^= 1
					}
					p.SSHFS.HostKeyFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(fp[:])
				}
			case "ossfs":
				p.OSSFS = &protocol.OSSFSConfig{Bucket: "bucket", Endpoint: "https://objects.example", Region: "region", Prefix: "team", UsePathStyle: true, AccessKeyIDSecretRef: "id", SecretAccessKeySecretRef: "key"}
			}
			values := map[string]map[string]string{}
			for _, ref := range p.SecretRefs() {
				values[ref] = map[string]string{"VALUE": "fixture-" + ref}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			m := protocol.Mount{Target: "/data/demo", Dataset: p.ID, ReadOnly: !p.ReadOnly && tc.mode != "writable"}
			err := d.Mount(ctx, p, m, values)
			var proof struct {
				Args, Staged []string
				PID          int
			}
			raw, _ := os.ReadFile(path("proof"))
			ran := json.Unmarshal(raw, &proof) == nil
			if ran && proof.PID > 1 && err == nil {
				defer syscall.Kill(proof.PID, syscall.SIGKILL)
			}
			if (err == nil) != (tc.want != "") || ctx.Err() != nil || strings.Contains(fmt.Sprint(err), "fixture-") {
				t.Fatalf("unexpected result: %v, backend ran: %t", err, ran)
			}
			if ran != (tc.mode != "mismatch") {
				t.Fatal("unexpected backend invocation")
			}
			if files, err := os.ReadDir(d.RuntimeDir); err != nil || len(files) != 0 {
				t.Fatal("credentials retained")
			}
			for _, file := range proof.Staged {
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Fatal("staging file retained")
				}
			}
			if tc.want == "" {
				return
			}
			if !reflect.DeepEqual(proof.Args, strings.Fields(tc.want)) {
				t.Fatalf("unexpected argv: %q", proof.Args)
			}
			if syscall.Kill(proof.PID, 0) != nil {
				t.Fatal("daemon did not survive launcher")
			}
			checks, _ := os.ReadFile(path("access"))
			last := "! -w"
			if tc.mode == "writable" {
				last = "-w"
			}
			var want string
			for _, flag := range []string{"-r", "-x", last} {
				want += "-u sbx -- /usr/bin/test " + flag + " " + target + "\n"
			}
			if string(checks) != want {
				t.Fatal("missing workload checks")
			}
		})
	}
	testExit := func(code int, name string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), path(name), args...)
		out, err := cmd.CombinedOutput()
		if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != code || strings.Contains(string(out), "fixture-") || strings.Contains(string(out), root) {
			t.Fatalf("unexpected diagnostic: %s, %v", out, err)
		}
	}
	put("mismatch", "")
	if err := os.WriteFile(path("identity"), []byte("fixture-private"), 0600); err != nil {
		t.Fatal(err)
	}
	testExit(untrusted, "hbx-fuse-sshfs", "mount", "--host", "files.example", "--port", "2222", "--user", "alice", "--remote-path", "/share", "--strict-host-key-checking=yes", "--identity-file", path("identity"), "--host-key-fingerprint", "SHA256:"+strings.Repeat("A", 43), target)
	testExit(invalid, "adapter", "mount", "--store", "fixture-value", target)
	put("table", "")
	if err := os.WriteFile(path("dsn"), []byte("fixture-dsn"), 0600); err != nil {
		t.Fatal(err)
	}
	// Run outside Driver.Mount as well, so driver cleanup cannot mask a leak.
	for _, fail := range []bool{false, true} {
		put("table", namespaceMount)
		os.Remove(path("proof"))
		if fail {
			put("fail", "")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		cmd := exec.CommandContext(ctx, path("hbx-fuse-layerfs"), "mount", "--store", "store", "--dsn-file", path("dsn"), target)
		// Fail promptly if an inherited pipe prevents EOF after launcher exit.
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.CombinedOutput()
		cancel()
		var proof struct {
			PID    int
			Staged []string
		}
		raw, _ := os.ReadFile(path("proof"))
		if json.Unmarshal(raw, &proof) != nil || proof.PID < 2 || len(proof.Staged) != 1 {
			t.Fatal("missing direct launch proof")
		}
		if !fail {
			time.Sleep(50 * time.Millisecond)
			if syscall.Kill(proof.PID, 0) != nil {
				t.Fatal("foreground daemon did not outlive CombinedOutput")
			}
			_ = syscall.Kill(proof.PID, syscall.SIGKILL)
		}
		if (err != nil) != fail || (fail && (cmd.ProcessState.ExitCode() != failed || string(out) != "mount did not become ready\n")) || (!fail && len(out) != 0) {
			t.Fatal("unexpected status or output")
		}
		if _, err := os.Stat(filepath.Dir(proof.Staged[0])); !os.IsNotExist(err) {
			t.Fatal("launcher retained credentials")
		}
	}
	put("table", "")
	if err := os.Remove(path("layerfs")); err != nil {
		t.Fatal(err)
	}
	testExit(unavailable, "hbx-fuse-layerfs", "mount", "--store", "store", "--dsn-file", path("dsn"), target)
	if err := os.Symlink(path("dsn"), path("link")); err != nil {
		t.Fatal(err)
	}
	testExit(invalid, "hbx-fuse-layerfs", "mount", "--store", "store", "--dsn-file", path("link"), target)
	if err := os.Symlink(target, path("data/link")); err != nil {
		t.Fatal(err)
	}
	testExit(invalid, "hbx-fuse-layerfs", "mount", "--store", "store", "--dsn-file", path("dsn"), path("data/link"))
}
