package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// RemoteSession runs entirely in the agent. The privileged process gets a
// transmission socket and a single shutdown operation, never a device key.
type RemoteSession interface {
	ServeConn(context.Context, net.Conn) error
	Size() uint64
	Hibernate(context.Context) error
	Close() error
}

type sessionKey struct{}
type sessionSource struct {
	lifetime context.Context
	open     func() (RemoteSession, error)
}

// WithVolume binds a lazy opener to one launch. Its lifetime outlives the
// launch RPC but ends when the agent stops serving its execution lease.
func WithVolume(ctx, lifetime context.Context, open func() (RemoteSession, error)) context.Context {
	return context.WithValue(ctx, sessionKey{}, sessionSource{lifetime, open})
}

func bridgeBinding(b protocol.Sandbox) [32]byte {
	return sha256.Sum256([]byte(b.ID + "\x00" + b.Project + "\x00" + b.VolumeID + "\x00" + b.WorkDiskID))
}

const sealRequest byte = 1
const sealComplete byte = 2

// Only the verified worker can request handoff, after the VMM has exited
// and the kernel has disconnected. Join the NBD loop before the final
// flush and seal. A dead control socket never authorizes a release.
func (s sessionSource) serve(control, data net.Conn, b protocol.Sandbox) error {
	defer control.Close()
	defer data.Close()
	ctx, cancel := context.WithCancel(s.lifetime)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { control.Close(); data.Close() })
	defer stop()
	var binding [32]byte
	if err := control.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if _, err := io.ReadFull(control, binding[:]); err != nil || binding != bridgeBinding(b) {
		return bds.ErrFenced
	}
	session, err := s.open()
	if err != nil {
		return err
	}
	defer session.Close()
	if err = binary.Write(control, binary.BigEndian, session.Size()); err != nil {
		return err
	}
	if err = control.SetDeadline(time.Time{}); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- session.ServeConn(ctx, data) }()
	var request [1]byte
	_, err = io.ReadFull(control, request[:])
	if err != nil || request[0] != sealRequest {
		cancel()
		<-done
		return bds.ErrFenced
	}
	final, finish := context.WithTimeout(ctx, (BDSDrive{}).sealBudget())
	defer finish()
	select {
	case err = <-done:
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
	case <-final.Done():
		cancel()
		<-done
		return final.Err()
	}
	if err = session.Hibernate(final); err != nil {
		return err
	}
	_, err = control.Write([]byte{sealComplete})
	return err
}
