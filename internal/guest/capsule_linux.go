package guest

import (
	"errors"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"os"
)

// VerifyCapsule checks the provisioned boot files before guest workloads start.
func VerifyCapsule(c protocol.CapsuleBinding) error {
	files, err := c.Files()
	if err != nil {
		return err
	}
	host, err := os.Hostname()
	if err != nil || host != c.Hostname {
		return errors.New("capsule hostname mismatch")
	}
	target, err := os.Readlink("/etc/localtime")
	if err != nil || target != c.LocaltimeTarget() {
		return errors.New("capsule localtime mismatch")
	}
	for path, want := range files {
		b, e := os.ReadFile(path)
		if e != nil || string(b) != want {
			return errors.New("capsule boot identity mismatch")
		}
	}
	return nil
}
