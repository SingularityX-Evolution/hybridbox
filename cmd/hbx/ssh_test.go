package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"
)

func TestSSHProxyGrantClockDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		node := tailcat.NewPrivateKey()
		peer := key.NewNode().Public().String()
		b := protocol.SSHBinding{
			Subject: "alice", Project: "test", SandboxID: "sbx-a", NodeID: "node-a",
			NodePeerKey: node.Private.Public().String(), BootID: "boot-a", Generation: 1,
			HostKeySHA256: "SHA256:" + strings.Repeat("A", 43), KeyRevision: 1, Profile: protocol.SSHShell,
		}
		c := protocol.Connection{Address: string(node.Public.Addr()), SSH: &b}
		now := time.Now().UTC()
		g := protocol.Grant{
			ID: "grant-a", Actor: b.Subject, Project: b.Project, SourcePeerKey: peer,
			TargetNodeID: b.NodeID, TargetSandboxID: b.SandboxID, TargetGeneration: b.Generation,
			Action: protocol.ActionSSHTunnel, TargetBootID: b.BootID, PolicyRevision: 1,
			SSHProfile: b.Profile, SSHKeyRevision: b.KeyRevision, SSHHostKeySHA256: b.HostKeySHA256,
			IssuedAt: now.Add(5 * time.Second), ExpiresAt: now.Add(time.Minute),
		}
		check := func(g protocol.Grant) error {
			raw, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			c.Grant = protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: strings.Repeat("A", 86)}
			_, err = sshProxyGrant(c, b, peer)
			return err
		}
		if err := check(g); err != nil {
			t.Fatal(err)
		}
		g.IssuedAt = g.IssuedAt.Add(time.Millisecond)
		if err := check(g); !errors.Is(err, authz.ErrGrantClockSkew) || !strings.Contains(err.Error(), "check system clock") {
			t.Fatalf("missing clock diagnostic: %v", err)
		}
		g.IssuedAt, g.ExpiresAt = now.Add(-time.Minute), now
		if err := check(g); !errors.Is(err, authz.ErrGrantExpired) {
			t.Fatalf("missing expiry diagnostic: %v", err)
		}
		g.ExpiresAt, g.Actor = now.Add(time.Minute), "other"
		if err := check(g); err == nil || err.Error() != "SSH grant scope mismatch" {
			t.Fatalf("wrong scope diagnostic: %v", err)
		}
	})
}

func localSSHFixture(t *testing.T, root string, seed byte) sshLocal {
	k, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public())
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	return sshLocal{Alias: "sandbox-1", SandboxID: "sbx-a", Project: "poc", Subject: "alice", NodeID: "node-1", HostKey: pub, Fingerprint: ssh.FingerprintSHA256(k), Origin: "https://control.test", CAHash: "trust", ClientPath: filepath.Join(root, "hbx client.json"), Identity: filepath.Join(root, "id_ed25519"), Program: filepath.Join(root, "Program Files", "hbx"), PinRevision: 1, Included: true}
}

func TestSSHConfigAndRemoval(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := client.EnsurePrivateDir(filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	root, e := sshRoot()
	if e != nil {
		t.Fatal(e)
	}
	top := filepath.Join(home, ".ssh", "config")
	existing := "Host elsewhere\n  User existing\nHost *\n  ServerAliveInterval 20\n"
	if e = client.WritePrivateFile(top, []byte(existing)); e != nil {
		t.Fatal(e)
	}
	l := localSSHFixture(t, root, 1)
	save := func() {
		t.Helper()
		if e = saveSSHLocal(root, &l, "", "", true); e != nil {
			t.Fatal(e)
		}
	}
	save()
	save()
	read := func(p string) string {
		t.Helper()
		b, e := client.ReadPrivateFile(p, 1<<20)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	if read(top) != sshInclude+existing {
		t.Fatal("include not idempotent")
	}
	conf := read(filepath.Join(root, "config"))
	for _, want := range []string{"Host sandbox-1", "HostKeyAlias " + l.id(), "StrictHostKeyChecking yes", "ClearAllForwardings yes", "ssh-proxy sbx-a --binding " + l.id(), "/Program Files/hbx\" --config \""} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %s: %s", want, conf)
		}
	}
	if strings.ContainsAny(conf, "%$") || strings.Contains(conf, "control.test") || strings.Contains(conf, "nodekey:") {
		t.Fatal("sensitive data or untrusted substitution in config")
	}
	if read(filepath.Join(root, "known_hosts")) != l.id()+" "+l.HostKey+"\n" || read(filepath.Join(root, "empty_global_hosts")) != "" {
		t.Fatal("incorrect host key set")
	}
	got, e := readSSHLocal(root, l.id())
	if e != nil || got != l {
		t.Fatal(got, e)
	}
	l = localSSHFixture(t, root, 2)
	l.PinRevision++
	if e = saveSSHLocal(root, &l, "", "", true); e == nil {
		t.Fatal("silently accepted a new host key")
	}
	if e = saveSSHLocal(root, &l, "", l.Fingerprint, true); e != nil {
		t.Fatal(e)
	}
	if e = saveSSHLocal(root, nil, l.Alias, "", true); e != nil || read(top) != existing || read(filepath.Join(root, "known_hosts")) != "" {
		t.Fatal("incomplete removal", e)
	}
	backups, _ := filepath.Glob(filepath.Join(root, "backup-*"))
	if len(backups) != 2 {
		t.Fatal("missing user config backups")
	}
	if runtime.GOOS != "windows" {
		if e = os.Symlink(top, filepath.Join(root, "bindings", l.id()+".json")); e != nil {
			t.Fatal(e)
		}
		if e = saveSSHLocal(root, &l, "", "", true); e == nil || read(top) != existing {
			t.Fatal("followed symlink")
		}
	}
}

func TestSSHRejectsUnsafeInputAndBinaryJSON(t *testing.T) {
	for _, line := range []string{"Host test", "Host TeSt", "Host t*", "Include other", "Match exec anything", "# >>> hbx >>>"} {
		if _, e := sshTop(line, []string{"test"}); e == nil {
			t.Fatal(line)
		}
	}
	root := t.TempDir()
	l := localSSHFixture(t, root, 3)
	for _, suffix := range []string{"\nHost evil", "%h", "$(test)", "&other", "\""} {
		bad := l
		bad.Program += suffix
		if _, e := bad.render(root); e == nil {
			t.Fatal("unsafe path accepted")
		}
	}
	for _, input := range []string{l.HostKey + "\n\n", l.HostKey + "\r\n\r\n", l.HostKey + "\r\n" + l.HostKey, l.HostKey + "\r comment", l.HostKey + "\r\r\n", "restrict " + l.HostKey, "# key", "PRIVATE KEY"} {
		if _, e := readSSHPublic(strings.NewReader(input)); e == nil {
			t.Fatal("unsafe key accepted")
		}
	}
	if k, e := readSSHPublic(strings.NewReader(l.HostKey + " name\n")); e != nil || k != l.HostKey {
		t.Fatal(k, e)
	}
	var out, diag bytes.Buffer
	if e := run(context.Background(), []string{"--json", "ssh-proxy", "sbx-a"}, strings.NewReader(""), &out, &diag); e == nil || out.Len() != 0 {
		t.Fatal("binary stream polluted")
	}
}

func TestSSHCLIWithPinnedControl(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := client.EnsurePrivateDir(filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	l := localSSHFixture(t, home, 3)
	sb := protocol.Sandbox{ID: l.SandboxID, Project: l.Project, NodeID: l.NodeID, Name: "research", BootID: "boot", Generation: 1}
	binding := protocol.SSHBinding{Project: l.Project, NodeID: l.NodeID, SandboxID: l.SandboxID, Subject: l.Subject, Generation: 1, BootID: "boot", HostPublicKey: l.HostKey, HostKeySHA256: l.Fingerprint, PinRevision: 1, Profile: protocol.SSHShell, NodePeerKey: key.NewNode().Public().String(), KeyRevision: 1}
	pub := localSSHFixture(t, home, 4)
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/sandboxes":
			_ = enc.Encode([]protocol.Sandbox{sb})
		case "/v1/sandboxes/sbx-a/ssh/keys":
			if r.Method == "POST" {
				var add protocol.SSHAdd
				if json.NewDecoder(r.Body).Decode(&add) != nil || len(add.Keys) != 1 || add.Keys[0] != pub.HostKey {
					t.Error("incorrect key upload")
				}
				w.WriteHeader(202)
			}
			_ = enc.Encode(protocol.SSHKeyList{Keys: []protocol.SSHKey{{ID: "key-1", Fingerprint: pub.Fingerprint}}, Revision: 1, AppliedRevision: 1})
		case "/v1/sandboxes/sbx-a/ssh/keys/remove":
			var req protocol.SSHRemove
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.KeyID != "key-1" {
				t.Error("incorrect removal")
			}
			_ = enc.Encode(protocol.SSHKeyList{Revision: 2})
		case "/v1/sandboxes/sbx-a/ssh/info":
			_ = enc.Encode(binding)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	for _, args := range [][]string{{"ssh", "key", "add", "research", "--stdin"}, {"ssh", "key", "list", "research", "--all-users"}, {"ssh-config", "research", "--write", "--alias", "lab"}, {"ssh", "key", "remove", "research", "--fingerprint", pub.Fingerprint, "--yes"}, {"ssh", "config", "lab", "--remove"}} {
		out, diag, e := callRemoteCLI(cfg, args, pub.HostKey+" someone\r\n")
		if e != nil || strings.Contains(out+diag, "fixture-user") || strings.Contains(out+diag, pub.HostKey) {
			t.Fatalf("SSH CLI %v failed: %v %s", args, e, diag)
		}
	}
}

func TestSSHGlobalFlags(t *testing.T) {
	t.Setenv("HBX_CONFIG", "")
	t.Setenv("HBX_NO_AUTO_JSON", "")
	for _, cmd := range []string{
		"ssh-proxy sbx-a --binding b",
		"ssh sbx-a -- echo --json --config foreign -o json",
		"ssh config sbx-a --write", "ssh-config sbx-a --remove",
		"ssh config sbx-a --refresh-host-key", "ssh key list sbx-a --all-users",
		"ssh key add sbx-a --wait --json", // the value belongs to --wait, even if invalid
	} {
		want := strings.Fields(cmd)
		args := slices.Clone(want)
		wantQuiet := !slices.Contains(args, "--")
		if wantQuiet {
			args = append(args, "--quiet")
		}
		a := app{out: io.Discard}
		got, err := a.globals(args)
		if err != nil || a.json || a.quiet != wantQuiet || !slices.Equal(got, want) {
			t.Errorf("global flags changed %q: %v json=%t quiet=%t err=%v", cmd, got, a.json, a.quiet, err)
		}
	}
	for _, cmd := range []string{"ssh-proxy sbx-a -o json", "--json ssh-proxy sbx-a", "ssh-proxy sbx-a --output=json", "ssh-proxy --help"} {
		out, diag, err := callRemoteCLI(filepath.Join(t.TempDir(), "absent"), strings.Fields(cmd), "")
		if err == nil || out != "" || diag == "" || (!strings.Contains(cmd, "--help") && !strings.Contains(diag, "binary stdio")) {
			t.Errorf("proxy output for %q: %q %q %v", cmd, out, diag, err)
		}
	}
}

func TestSSHNoUpdateNotice(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HBX_NO_UPDATE_CHECK", "")
	oldVersion, enabled, tty := version, enableNotices, isTerminal
	defer func() { version, enableNotices, isTerminal = oldVersion, enabled, tty }()
	version, enableNotices = "v1.0.0", true
	isTerminal = func(io.Writer) bool { return true }
	dir := filepath.Join(home, ".hbx")
	if err := client.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	cache, _ := json.Marshal(notice{Checked: time.Now(), Latest: "v1.0.1"})
	if err := client.WritePrivateFile(filepath.Join(dir, "update-check.json"), cache); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"ssh", "ssh-proxy", "ssh-config", "list"} {
		var out, diag bytes.Buffer
		a := app{out: &out, errout: &diag}
		a.updateNotice(t.Context(), cmd)()
		if out.Len() != 0 || (diag.Len() != 0) != (cmd == "list") {
			t.Errorf("unexpected update notice for %s: %q %q", cmd, out.String(), diag.String())
		}
	}
}

func TestSSHConfigLookup(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HBX_CONFIG", "")
	t.Setenv("HBX_NO_AUTO_JSON", "")
	path := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sandboxes" {
			t.Errorf("unexpected route %s", r.URL.Path)
		}
		// Stop after authenticated discovery, before spawning a native client.
		_ = json.NewEncoder(w).Encode([]protocol.Sandbox{})
	})
	cfg, err := client.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(home, defaultConfig), defaultConfig, ".sbx/client.json", filepath.Join(home, ".sbx", "client.json")}
	for _, p := range paths {
		if err := client.Save(p, cfg); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range paths {
		for _, cmd := range []string{"ssh missing -- echo --json", "ssh key list missing", "ssh config missing"} {
			a := app{out: io.Discard, errout: io.Discard}
			err := a.dispatch(t.Context(), strings.Fields(cmd))
			if err == nil || !strings.Contains(err.Error(), "sandbox not found") || a.json || a.loadedPath != p {
				t.Fatalf("%s: loaded %q, want %q: %v", cmd, a.loadedPath, p, err)
			}
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HBX_CONFIG", filepath.Join(home, "missing"))
	out, diag, err := callRemoteCLI(path, []string{"ssh-proxy", "missing"}, "")
	if err == nil || out != "" || !strings.Contains(diag, "sandbox not found") || json.Valid([]byte(diag)) {
		t.Fatalf("proxy with leading --config: %q %q %v", out, diag, err)
	}
}

func TestSSHSystemConfigParser(t *testing.T) {
	ssh, e := exec.LookPath("ssh")
	if e != nil {
		t.Skip("system OpenSSH unavailable")
	}
	root := t.TempDir()
	l := localSSHFixture(t, filepath.Join(root, "Program Files (x86)", "RUNNER~1", "工作区"), 5)
	conf, e := l.render(root)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "config")
	if e = os.WriteFile(file, []byte(conf), 0600); e != nil {
		t.Fatal(e)
	}
	out, e := exec.CommandContext(t.Context(), ssh, "-G", "-F", file, l.Alias).CombinedOutput()
	if e != nil {
		t.Fatalf("OpenSSH config: %v %s", e, out)
	}
	for _, want := range []string{"user sbx", "hostkeyalias " + l.id(), "ssh-proxy sbx-a --binding " + l.id(), "stricthostkeychecking true"} {
		if !strings.Contains(string(out), want) && !(want == "stricthostkeychecking true" && strings.Contains(string(out), "stricthostkeychecking yes")) {
			t.Fatalf("OpenSSH did not apply %q", want)
		}
	}
}

func TestSSHPortablePaths(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Program Files (x86)", "RUNNER~1", "用户 élève")
	l := localSSHFixture(t, root, 1)
	conf, err := l.render(root)
	if err != nil || !strings.Contains(conf, filepath.ToSlash(root)) {
		t.Fatalf("portable path rejected: %v", err)
	}
	for _, bad := range []string{"\x00", "\x01", "\t", "\r", "\n", "\u0085", "\xff", "\"", "'", "`", "%h", "%p", "$", "&", "|", ";", "<", ">", "*", "?", "[", "]", "!", "#", "^"} {
		x := l
		x.ClientPath += bad
		if _, err = x.render(root); err == nil {
			t.Errorf("unsafe suffix %q", bad)
		}
	}
	if safeSSHPath("//host/share/file") || safeSSHPath("relative") || runtime.GOOS != "windows" && safeSSHPath(root+"\\bad") {
		t.Fatal("unsafe path accepted")
	}
}

func TestSSHWindowsPublicKeyInput(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	l := localSSHFixture(t, home, 1)
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".ssh", "test.pub")
	line := l.HostKey + " a label\r\n"
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{path, ""} {
		keys, err := collectSSHPublic(selector, false)
		if err != nil || len(keys) != 1 || keys[0] != l.HostKey {
			t.Fatalf("CRLF file %q: %v", selector, err)
		}
	}
	for _, suffix := range []string{"", "\n", "\r", "\r\n"} {
		k, err := readSSHPublic(strings.NewReader(l.HostKey + suffix))
		if err != nil || k != l.HostKey {
			t.Fatalf("terminator %q: %v", suffix, err)
		}
	}
	if _, _, err := protocol.CanonicalSSHKey(line); err == nil {
		t.Fatal("protocol parser accepted CRLF")
	}
	maxLine := l.HostKey + " " + strings.Repeat("x", 8192-len(l.HostKey)-1)
	if _, err := readSSHPublic(strings.NewReader(maxLine + "\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := readSSHPublic(strings.NewReader(maxLine + "x\r\n")); err == nil {
		t.Fatal("oversized key accepted")
	}
}

func TestSSHPreviewAndPrivatePinRefresh(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	l := localSSHFixture(t, home, 1)
	rotated := localSSHFixture(t, home, 2)
	sb := protocol.Sandbox{ID: l.SandboxID, Project: l.Project, NodeID: l.NodeID, Name: "research", BootID: "boot", Generation: 1}
	binding := protocol.SSHBinding{Project: l.Project, NodeID: l.NodeID, SandboxID: l.SandboxID, Subject: l.Subject, Generation: 1, BootID: "boot", HostPublicKey: rotated.HostKey, HostKeySHA256: rotated.Fingerprint, PinRevision: 2, Profile: protocol.SSHShell, NodePeerKey: key.NewNode().Public().String(), KeyRevision: 1}
	cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sandboxes":
			_ = json.NewEncoder(w).Encode([]protocol.Sandbox{sb})
		case "/v1/sandboxes/sbx-a/ssh/info":
			_ = json.NewEncoder(w).Encode(binding)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	for _, path := range []string{"//server/share/key", "unsafe%h/../key"} {
		if _, _, err := callRemoteCLI(cfg, []string{"ssh", "config", "research", "--identity", path}, ""); err == nil {
			t.Fatal("accepted unsafe raw identity path")
		}
	}
	for _, args := range [][]string{{"ssh", "config"}, {"ssh", "config", "research"}, {"ssh-config", "research"}} {
		out, diag, err := callRemoteCLI(cfg, args, "")
		if err != nil || args[len(args)-1] == "research" && !strings.Contains(out, "ProxyCommand") {
			t.Fatalf("preview failed: %v %s", err, diag)
		}
		if _, err = os.Lstat(filepath.Join(home, ".ssh")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("preview created .ssh")
		}
	}
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0755); err != nil {
		t.Fatal(err)
	}
	root, err := sshRoot()
	if err != nil {
		t.Fatal(err)
	}
	top := filepath.Join(home, ".ssh", "config")
	const existing = "Include other.conf\nMatch all\n"
	if err = os.WriteFile(top, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}
	config, err := client.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.Origin = config.URL
	l.CAHash, err = sshTrust(config)
	if err != nil {
		t.Fatal(err)
	}
	l.ClientPath = cfg
	l.Included = false
	if err = saveSSHLocal(root, &l, "", "", false); err != nil {
		t.Fatal(err)
	}
	refresh := func(fp string) error {
		_, _, e := callRemoteCLI(cfg, []string{"ssh", "config", "research", "--refresh-host-key", "--expect", fp}, "")
		return e
	}
	if refresh(l.Fingerprint) == nil {
		t.Fatal("accepted stale expectation")
	}
	if err = refresh(rotated.Fingerprint); err != nil {
		t.Fatal(err)
	}
	got, err := readSSHLocal(root, l.id())
	l.HostKey, l.Fingerprint, l.PinRevision = rotated.HostKey, rotated.Fingerprint, 2
	if err != nil || got != l {
		t.Fatalf("refresh changed private binding metadata: %v %v", got, err)
	}
	hosts, err := client.ReadPrivateFile(filepath.Join(root, "known_hosts"), 4096)
	if err != nil || string(hosts) != l.id()+" "+l.HostKey+"\n" {
		t.Fatal("pin refresh failed", err)
	}
	other := l
	other.Project = "other"
	other.Alias = l.id()
	if err = saveSSHLocal(root, &other, "", "", false); err != nil {
		t.Fatal(err)
	}
	remove := func(id string) error {
		_, _, e := callRemoteCLI(cfg, []string{"ssh", "config", id, "--remove"}, "")
		return e
	}
	if remove(l.SandboxID) == nil {
		t.Fatal("removed ambiguous sandbox ID")
	}
	if err = remove(l.id()); err != nil {
		t.Fatal(err)
	}
	if _, err = readSSHLocal(root, l.id()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original binding retained")
	}
	if got, err = readSSHLocal(root, other.id()); err != nil || got != other {
		t.Fatal("binding ID did not take precedence over alias")
	}
	if err = remove(other.id()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(top); err != nil || string(data) != existing {
		t.Fatal("modified unrelated config")
	}
	if _, err = os.Stat(filepath.Join(root, "config")); err != nil {
		t.Fatal(err)
	}
}

func TestSSHRefreshRetainsInclude(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := client.EnsurePrivateDir(filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	root, err := sshRoot()
	if err != nil {
		t.Fatal(err)
	}
	l := localSSHFixture(t, root, 1)
	if err = saveSSHLocal(root, &l, "", "", true); err != nil {
		t.Fatal(err)
	}
	replacement := localSSHFixture(t, root, 2)
	replacement.PinRevision = 2
	replacement.Included = false
	replacement.Alias = "different"
	if err = saveSSHLocal(root, &replacement, "", replacement.Fingerprint, false); err != nil {
		t.Fatal(err)
	}
	got, err := readSSHLocal(root, l.id())
	if err != nil || !got.Included || got.Alias != l.Alias || got.HostKey != replacement.HostKey {
		t.Fatal("lost installed binding", err)
	}
}

func TestSSHParentSymlinkRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires Windows privileges")
	}
	home := t.TempDir()
	target := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(target, filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	for _, create := range []bool{true, false} {
		if _, err := sshRootPath(create); err == nil {
			t.Fatal("accepted parent symlink")
		}
	}
	if _, err := os.Lstat(filepath.Join(target, "hbx")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote through symlink")
	}
}
