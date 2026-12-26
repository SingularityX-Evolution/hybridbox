package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSSHKeyParsing(t *testing.T) {
	k, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	clean, fp, e := CanonicalSSHKey(pub + " local key")
	if e != nil || clean != pub || fp != ssh.FingerprintSHA256(k) {
		t.Fatal(clean, fp, e)
	}
	for _, bad := range []string{"", "# comment", "-----BEGIN OPENSSH PRIVATE KEY-----", "environment=x " + pub, "cert-authority " + pub, "command=x " + pub, "restrict " + pub, "from=x " + pub, pub + "\n" + pub, pub + "\r", pub + "\x00", pub + "\tcomment", pub + " " + strings.Repeat("a", 8192), strings.Replace(pub, "ed25519 ", "ed25519-cert-v01@openssh.com ", 1)} {
		if _, _, e := CanonicalSSHKey(bad); e == nil {
			t.Error("invalid SSH input accepted")
		}
	}
	for _, v := range []any{Grant{}, Connection{}, Desired{}, ConnectionRequest{}} {
		raw, _ := json.Marshal(v)
		if strings.Contains(string(raw), "ssh_") || strings.Contains(string(raw), "target_boot_id") {
			t.Fatal("legacy payload changed", string(raw))
		}
	}
}
