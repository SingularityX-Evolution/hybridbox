package guest

import (
	"errors"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func sshConfig(path string) []byte {
	return []byte(`HostKey /etc/ssh/ssh_host_ed25519_key
AllowUsers sbx
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM yes
StrictModes yes
AuthorizedKeysFile ` + path + `/authorized_keys
AuthorizedKeysCommand none
DisableForwarding yes
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
PermitUserRC no
PermitUserEnvironment no
PidFile none
PrintMotd no
PrintLastLog no
Subsystem sftp internal-sftp
`)
}

func validateSSHKeys(keys []string, digest string) error {
	bad := errors.New("isolated SSH keyset rejected")
	if len(keys) > 8 || protocol.SSHDigest(keys) != digest {
		return bad
	}
	seen := map[string]bool{}
	for _, key := range keys {
		canonical, fp, e := protocol.CanonicalSSHKey(key)
		if e != nil || canonical != key || seen[fp] {
			return bad
		}
		seen[fp] = true
	}
	return nil
}
