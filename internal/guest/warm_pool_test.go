package guest

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func TestWarmClaimRequiresBlankAndSingleKey(t *testing.T) {
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"+strings.Repeat("k", 32)))
	if runtimeutil.WarmKey(key+" comment\n") != key {
		t.Fatal("valid key lost")
	}
	for _, bad := range []string{"", key + "\n" + key, "command=ignored " + key, "ssh-rsa " + strings.Fields(key)[1], key[:len(key)-1]} {
		if runtimeutil.WarmKey(bad) != "" {
			t.Fatal("invalid key accepted")
		}
	}
	for _, c := range []*WarmClaim{nil, {SandboxID: "../bad"}, {SandboxID: "valid", AuthorizedKey: key, Entropy: make([]byte, 64)}} {
		if reply := Handle(t.Context(), Request{Action: "claim-warm-vm", WarmClaim: c, BootID: "invalid"}); reply.Error == "" || reply.HostKey != "" || reply.BootID != "" {
			t.Fatal("unverified boot accepted")
		}
	}
}
