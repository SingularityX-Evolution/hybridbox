package guest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
)

type managementIdentity struct {
	HostKey, Signer string
	conn            net.Conn
}

func (s *SSH) VerifiedSSHKeys(ctx context.Context) (string, string, error) {
	var id managementIdentity
	c, e := s.dialVerified(ctx, &id)
	if e != nil {
		return "", "", e
	}
	c.Close()
	return id.HostKey, id.Signer, nil
}

type sshProcessConn struct {
	net.Conn // underlying socket enforces deadlines, never used for plaintext
	in       io.WriteCloser
	out      io.Reader
	session  *ssh.Session
	once     sync.Once
	stop     func() bool
}

func (c *sshProcessConn) Read(b []byte) (int, error)  { return c.out.Read(b) }
func (c *sshProcessConn) Write(b []byte) (int, error) { return c.in.Write(b) }
func (c *sshProcessConn) CloseWrite() error           { return c.in.Close() }
func (c *sshProcessConn) Close() error {
	c.once.Do(func() { c.stop(); _ = c.Conn.Close(); _ = c.session.Close() })
	return nil
}

// OpenIsolatedSSH runs a fixed non-PTY subsystem on a dedicated management
// connection. Closing this socket interrupts even a stalled SSH session.
func (s *SSH) OpenIsolatedSSH(ctx context.Context, req protocol.SSHServe) (net.Conn, error) {
	var id managementIdentity
	c, e := s.dialVerified(ctx, &id)
	if e != nil {
		return nil, e
	}
	stop := context.AfterFunc(ctx, func() { id.conn.Close() })
	ok := false
	defer func() {
		if !ok {
			stop()
			id.conn.Close()
		}
	}()
	_, fp, e := protocol.CanonicalSSHKey(id.HostKey)
	if e != nil || fp != req.HostKeySHA256 {
		return nil, errors.New("guest identity changed")
	}
	if e = id.conn.SetDeadline(time.Now().Add(10 * time.Second)); e != nil {
		return nil, e
	}
	session, e := c.NewSession()
	if e != nil {
		return nil, e
	}
	in, e := session.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := session.StdoutPipe()
	if e != nil {
		return nil, e
	}
	session.Stderr = io.Discard
	if e = session.Start("sudo -n -- " + HelperPath + " ssh-serve"); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(req)
	if e != nil || len(raw) > 4096 {
		return nil, errors.New("invalid SSH preamble")
	}
	if e = binary.Write(in, binary.BigEndian, uint32(len(raw))); e != nil {
		return nil, e
	}
	if _, e = in.Write(raw); e != nil {
		return nil, e
	}
	var ack [1]byte
	if _, e = io.ReadFull(out, ack[:]); e != nil || ack[0] != 1 {
		return nil, errors.New("guest SSH startup rejected")
	}
	ok = true
	return &sshProcessConn{Conn: id.conn, in: in, out: out, session: session, stop: stop}, nil
}
