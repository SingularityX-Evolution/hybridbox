package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// RemoteSession runs entirely in the agent. The privileged process gets a
// transmission socket and a single shutdown operation, never a device key.
type RemoteSession interface {
	ServeConn(context.Context, net.Conn) error
	Size() uint64
	CanInitialize() bool
	Hibernate(context.Context) error
	Close() error
}

type workspaceLayout struct {
	Size       uint64
	Initialize bool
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

// acceptBridge keeps the listener open until the bound control stream and
// its data stream arrive from one process. Reject non-root peers before any
// read. Bound both the read time and the number of unmatched root helpers.
func acceptBridge(l *net.UnixListener, b protocol.Sandbox, peer func(*net.UnixConn, int) (int32, error)) (*net.UnixConn, *net.UnixConn, error) {
	defer l.Close()
	type pending struct {
		pid     int32
		control *net.UnixConn
	}
	const maxPending = 8
	var waiting []pending
	defer func() {
		for _, p := range waiting {
			p.control.Close()
		}
	}()
	expected := bridgeBinding(b)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, nil, err
		}
		pid, err := peer(c, 0)
		if err != nil || pid <= 0 {
			c.Close()
			continue
		}
		for i, p := range waiting {
			if p.pid == pid {
				waiting = slices.Delete(waiting, i, i+1)
				return p.control, c, nil
			}
		}
		var binding [sha256.Size]byte
		if err = c.SetReadDeadline(time.Now().Add(2 * time.Second)); err == nil {
			_, err = io.ReadFull(c, binding[:])
		}
		if err != nil || binding != expected || c.SetReadDeadline(time.Time{}) != nil {
			c.Close()
			continue
		}
		if len(waiting) == maxPending {
			waiting[0].control.Close()
			waiting = waiting[1:]
		}
		waiting = append(waiting, pending{pid, c})
	}
}

const sealRequest byte = 1
const sealComplete byte = 2

// Only the verified worker can request handoff, after the VMM has exited
// and the kernel has disconnected. Join the NBD loop before the final
// flush and seal. A dead control socket never authorizes a release.
func (s sessionSource) serve(control, data net.Conn) error {
	defer control.Close()
	defer data.Close()
	ctx, cancel := context.WithCancel(s.lifetime)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { control.Close(); data.Close() })
	defer stop()
	if err := control.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	session, err := s.open()
	if err != nil {
		return err
	}
	defer session.Close()
	if err = binary.Write(control, binary.BigEndian, workspaceLayout{session.Size(), session.CanInitialize()}); err != nil {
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
