package agent

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
)

func TestSSHRejectsManagementMaterial(t *testing.T) {
	k, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	b := protocol.Sandbox{ID: "sbx-a", BootID: "boot"}
	p := protocol.SSHProjection{SandboxID: b.ID, BootID: b.BootID, Slot: "slot-x", Revision: 1, Keys: []string{pub}}
	p.Digest = protocol.SSHDigest(p.Keys)
	if !safeProjection(p, b, "host", "signer") || safeProjection(p, b, pub, "signer") || safeProjection(p, b, "host", pub) {
		t.Fatal("wrong management key separation")
	}
	p.BootID = "other"
	if safeProjection(p, b, "host", "signer") {
		t.Fatal("wrong boot")
	}
}
