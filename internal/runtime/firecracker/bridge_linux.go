//go:build linux

package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Abstract sockets have no filesystem ACL. Authenticate both ends and bind
// both connections to the same process before sending any block traffic.
func bridgePeer(c *net.UnixConn, uid int) (int32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *unix.Ucred
	var e error
	err = raw.Control(func(fd uintptr) { peer, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || e != nil || peer == nil || int(peer.Uid) != uid || peer.Pid <= 0 {
		return 0, bds.ErrFenced
	}
	return peer.Pid, nil
}
func bridgeAddr(id string) *net.UnixAddr { return &net.UnixAddr{Name: "@hbx-" + id, Net: "unix"} }

func (a *Adapter) startBridge(ctx context.Context, b protocol.Sandbox) (string, func(), error) {
	source, ok := ctx.Value(sessionKey{}).(sessionSource)
	if !ok || source.lifetime == nil || source.open == nil {
		return "", nil, bds.ErrFenced
	}
	id := protocol.NewID("bds")
	l, err := net.ListenUnix("unix", bridgeAddr(id))
	if err != nil {
		return "", nil, err
	}
	release, err := a.reserveDrive(b.ID)
	if err != nil {
		l.Close()
		return "", nil, err
	}
	accepted := make(chan struct{})
	go func() {
		control, data, err := acceptBridge(l, b, bridgePeer)
		if err != nil {
			release()
			close(accepted)
			return
		}
		defer release()
		close(accepted)
		_ = source.serve(control, data)
	}()
	// Join the handshake only. An established session outlives the launch.
	return id, func() { l.Close(); <-accepted }, nil
}

type remoteDrive struct {
	control, data *net.UnixConn
	layout        workspaceLayout
}

func connectDrive(in driveInput, b protocol.Sandbox) (*remoteDrive, error) {
	if !validBridge(in.Bridge) || in.Config.AgentUID < 100 {
		return nil, bds.ErrRange
	}
	addr := bridgeAddr(in.Bridge)
	c, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return nil, err
	}
	d := &remoteDrive{control: c}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	pid, err := bridgePeer(c, in.Config.AgentUID)
	if err != nil {
		return nil, err
	}
	d.data, err = net.DialUnix("unix", nil, addr)
	if err != nil {
		return nil, err
	}
	agent, err := bridgePeer(d.data, in.Config.AgentUID)
	if err != nil || pid != agent {
		return nil, bds.ErrFenced
	}
	if err = c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}
	if err = binary.Write(c, binary.BigEndian, bridgeBinding(b)); err != nil {
		return nil, err
	}
	if err = binary.Read(c, binary.BigEndian, &d.layout); err != nil || d.layout.Size == 0 || d.layout.Size > protocol.MaxVolumeBytes || d.layout.Size%bds.PageSize != 0 || d.layout.Initialize && b.VolumeWriterEpoch != 1 {
		return nil, bds.ErrRange
	}
	ok = true
	return d, nil
}

func (d *remoteDrive) attach(ctx context.Context, policy BDSDrive) (dataDevice, error) {
	return bds.AttachKernelConn(ctx, d.layout.Size, bds.KernelConfig{Slots: policy.Slots, RequestTimeout: remoteRequestTimeout}, func() (*net.UnixConn, error) {
		if d.data == nil {
			return nil, bds.ErrFenced
		}
		c := d.data
		d.data = nil
		return c, nil
	})
}

func (d *remoteDrive) Close() error {
	if d.data != nil {
		d.data.Close()
	}
	return d.control.Close()
}

func (d *remoteDrive) Seal(ctx context.Context) (bds.Digest, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return bds.Digest{}, bds.ErrRange
	}
	if err := d.control.SetDeadline(deadline); err != nil {
		return bds.Digest{}, err
	}
	if _, err := d.control.Write([]byte{sealRequest}); err != nil {
		return bds.Digest{}, err
	}
	var ack [1]byte
	if _, err := io.ReadFull(d.control, ack[:]); err != nil || ack[0] != sealComplete {
		return bds.Digest{}, errors.New("BDS handoff not confirmed")
	}
	return bds.Digest{}, nil
}
