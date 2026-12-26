package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"
)

func localSSHFixture(t *testing.T, root string, seed byte) sshLocal {
	k, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public())
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	return sshLocal{Alias: "sandbox-1", SandboxID: "sbx-a", Project: "poc", Subject: "alice", NodeID: "node-1", HostKey: pub, Fingerprint: ssh.FingerprintSHA256(k), Origin: "https://control.test", CAHash: "trust", ClientPath: filepath.Join(root, "hbx client.json"), Identity: filepath.Join(root, "id_ed25519"), Program: filepath.Join(root, "Program Files", "hbx"), PinRevision: 1, Included: true}
}

func TestSSHConfigAndRemoval(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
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
	for _, input := range []string{l.HostKey + "\n\n", l.HostKey + "\r\n", "restrict " + l.HostKey, "# key", "PRIVATE KEY"} {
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
		out, diag, e := callRemoteCLI(cfg, args, pub.HostKey+" someone\n")
		if e != nil || strings.Contains(out+diag, "fixture-user") || strings.Contains(out+diag, pub.HostKey) {
			t.Fatalf("SSH CLI %v failed: %v %s", args, e, diag)
		}
	}
}

func TestSSHSystemConfigParser(t *testing.T) {
	ssh, e := exec.LookPath("ssh")
	if e != nil {
		t.Skip("system OpenSSH unavailable")
	}
	root := t.TempDir()
	l := localSSHFixture(t, root, 5)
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
