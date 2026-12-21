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
// The Windows quota=0 creator egress daemon (M1) uses Listener == nil, which
// binds an explicit loopback tcp4 address after normalize validates it.
//
// Current Windows limitation: only the loopback tcp4 listener is supported.
// M1 tracking (Windows creator egress daemon): a private local transport, if
// required, would be a named pipe or AF_UNIX socket whose protected NTFS DACL
// grants only the current user, verified like internal/client credentials.
func validateUnixListener(net.Listener) error {
	return ErrSuppliedListenerUnsupported
}
