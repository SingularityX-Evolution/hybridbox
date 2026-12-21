//go:build windows

package egress

import (
	"errors"
	"net"
)

// ErrSuppliedListenerUnsupported reports that Windows has no equivalent of the
// POSIX 0700-directory/0600-socket privacy proof for a supplied AF_UNIX
// listener, so the egress proxy refuses it rather than trusting it blindly.
var ErrSuppliedListenerUnsupported = errors.New("supplied proxy listeners are unsupported on Windows; leave Listener nil to use the validated 127.0.0.1 tcp4 listener")

// validateUnixListener fails closed on Windows. Go reports synthetic POSIX
// modes for NTFS paths, so the Unix privacy checks cannot be evaluated here.
// Creator streams use an in-process pipe after transport authentication.
// They never pass a caller-supplied socket through this gate.
func validateUnixListener(net.Listener) error {
	return ErrSuppliedListenerUnsupported
}
