package guest

import (
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestSSHIsolatedConfig(t *testing.T) {
	root := "/run/hbx-ssh/slot-a/1"
	cfg := string(sshConfig(root))
	for _, line := range []string{"HostKey /etc/ssh/ssh_host_ed25519_key", "AllowUsers sbx", "AuthorizedKeysFile " + root + "/authorized_keys", "AuthorizedKeysCommand none", "AuthenticationMethods publickey", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no", "UsePAM yes", "StrictModes yes", "DisableForwarding yes", "PermitUserRC no", "PermitUserEnvironment no", "Subsystem sftp internal-sftp"} {
		if strings.Count(cfg, line+"\n") != 1 {
			t.Fatal(line)
		}
	}
	if strings.Contains(cfg, "/home/") || strings.Contains(cfg, "Include ") || strings.Contains(cfg, "ListenAddress") {
		t.Fatal("unexpected external configuration")
	}
	for _, keys := range [][]string{{""}, {"restrict ssh-ed25519 invalid"}, {"# comment"}, {"bad\nkey"}} {
		if validateSSHKeys(keys, protocol.SSHDigest(keys)) == nil {
			t.Fatal("invalid projection")
		}
	}
	if validateSSHKeys(nil, protocol.SSHDigest(nil)) != nil || validateSSHKeys(nil, "bad") == nil {
		t.Fatal("invalid purge verification")
	}
}
