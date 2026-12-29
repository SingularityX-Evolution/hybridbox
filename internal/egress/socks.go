package egress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
)

// Sniff inside the per-connection HTTP worker so an idle client cannot
// stall Accept. HTTP keeps its original bytes and header deadline.
type mixedConn struct {
	net.Conn
	server *Server
	reader *bufio.Reader
}

func (c *mixedConn) Read(p []byte) (int, error) {
	if c.reader == nil {
		c.reader = bufio.NewReader(c.Conn)
		first, err := c.reader.Peek(1)
		if err != nil {
			return 0, err
		}
		if first[0] == 5 {
			c.serveSOCKS()
			return 0, io.EOF
		}
	}
	return c.reader.Read(p)
}
func (c *mixedConn) serveSOCKS() {
	defer c.Close()
	s := c.server
	diag.Mark(s.ctx, "socks")
	start := time.Now()
	established := false
	defer func() {
		if !established {
			diag.Record(s.ctx, "proxy_handshake", start, io.ErrUnexpectedEOF, 0)
		}
	}()
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c.reader, b); err != nil {
			return nil
		}
		return b
	}
	h := read(2)
	if h == nil {
		return
	}
	if !bytes.Contains(read(int(h[1])), []byte{0}) {
		c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	reply := func(code byte) error { _, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}); return err }
	req := read(4)
	if req == nil || req[0] != 5 || req[2] != 0 {
		return
	}
	if req[1] != 1 {
		reply(7)
		return
	}
	var host string
	switch req[3] {
	case 1, 4:
		n := 4
		if req[3] == 4 {
			n = 16
		}
		ip, ok := netip.AddrFromSlice(read(n))
		if !ok {
			return
		}
		host = ip.String()
	case 3:
		n := read(1)
		if n == nil || n[0] == 0 {
			return
		}
		var err error
		host, err = hostname(string(read(int(n[0]))))
		if err != nil {
			reply(8)
			return
		}
	default:
		reply(8)
		return
	}
	raw := read(2)
	if raw == nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(raw)))
	if port != "80" && port != "443" && !exactEndpoint(s.cfg.Policy, host, port) {
		s.audit(start, "CONNECT", host, port, "denied", "endpoint_denied")
		reply(2)
		return
	}
	up, err := s.dial(s.ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		reply(2)
		s.audit(start, "CONNECT", host, port, "denied", reasonFor(err))
		return
	}
	defer up.Close()
	defer diag.Mark(s.ctx, "target_close")
	deadline := time.Now().Add(s.cfg.TunnelLifetime)
	c.SetDeadline(deadline)
	up.SetDeadline(deadline)
	if reply(0) != nil {
		return
	}
	established = true
	diag.Record(s.ctx, "socks_ok", start, nil, 0)
	done := make(chan error, 2)
	go func() { _, err := io.Copy(up, c.reader); done <- err }()
	go func() { _, err := io.Copy(c.Conn, up); done <- err }()
	diag.Record(s.ctx, "proxy_copy", start, <-done, 0)
	c.Close()
	up.Close()
	<-done
	s.audit(start, "CONNECT", host, port, "tunnel_closed", "")
}
