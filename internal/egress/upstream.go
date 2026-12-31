package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Upstream lives only at the proxy executor. There is deliberately no serializable
// URL or credentials field, and parsing and handshake errors are opaque.
type Upstream struct {
	local               *localRoute
	kind, address, host string
	mu                  sync.RWMutex
	user, pass          []byte
	closed              bool
}

func (u *Upstream) Kind() string {
	if u == nil {
		return "direct"
	}
	return u.kind
}
func (u *Upstream) String() string   { return u.Kind() }
func (u *Upstream) GoString() string { return u.Kind() }

var errInvalidProxy = errors.New("invalid private upstream configuration")

func ParseUpstream(raw string) (*Upstream, error) {
	if raw == "direct" {
		return nil, nil
	}
	v, err := url.Parse(raw)
	if err != nil || v.Host == "" || (v.Path != "" && v.Path != "/") || v.RawQuery != "" || v.ForceQuery || strings.Contains(raw, "#") {
		return nil, errInvalidProxy
	}
	kind := v.Scheme
	switch kind {
	case "socks5h":
		kind = "socks5"
	case "http", "https", "socks5":
	default:
		return nil, errInvalidProxy
	}
	host, port, err := parsePolicyAuthority(v.Host, "", true)
	if err != nil {
		return nil, errInvalidProxy
	}
	if v.User != nil {
		user := v.User.Username()
		pass, _ := v.User.Password()
		if user == "" || strings.ContainsAny(user+pass, "\x00\r\n") || len(user) > 255 || len(pass) > 255 || (kind == "socks5" && pass == "") || (kind != "socks5" && strings.Contains(user, ":")) {
			return nil, errInvalidProxy
		}
	}
	u := &Upstream{kind: kind, address: net.JoinHostPort(host, port), host: host}
	if v.User != nil {
		pass, _ := v.User.Password()
		u.user = []byte(v.User.Username())
		u.pass = []byte(pass)
	}
	return u, nil
}

// Clear revokes reuse and erases the owned credential buffers. Pending
// handshakes stop with their stream context before releasing the read lock.
func (u *Upstream) Clear() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	clear(u.user)
	clear(u.pass)
}
func (u *Upstream) dial(ctx context.Context, d Dialer, host, port string) (net.Conn, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.closed {
		return nil, errDialFailed
	}
	raw, err := d.DialContext(ctx, "tcp", u.address)
	if err != nil {
		return nil, errDialFailed
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok || raw.SetDeadline(deadline) != nil {
		raw.Close()
		return nil, errDialFailed
	}
	c := raw
	if u.kind == "https" {
		secure := tls.Client(raw, &tls.Config{ServerName: u.host, MinVersion: tls.VersionTLS12})
		err = secure.HandshakeContext(ctx)
		c = secure
	}
	if err == nil {
		switch u.kind {
		case "socks5":
			err = u.socks(c, host, port)
		case "http", "https":
			c, err = u.connect(c, net.JoinHostPort(host, port))
		default:
			err = errDialFailed
		}
	}
	if err != nil || !stop() || c.SetDeadline(time.Time{}) != nil {
		raw.Close()
		return nil, errDialFailed
	}
	return c, nil
}

// Reader preserves any tunneled bytes coalesced with the CONNECT response.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (u *Upstream) connect(c net.Conn, target string) (net.Conn, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if u.user != nil {
		raw := append(append(append([]byte{}, u.user...), ':'), u.pass...)
		defer clear(raw)
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString(raw))
	}
	if req.Write(c) != nil {
		return nil, errDialFailed
	}
	limit := &io.LimitedReader{R: c, N: 32 << 10}
	buf := bufio.NewReader(limit)
	resp, err := http.ReadResponse(buf, req)
	if err != nil || limit.N == 0 || resp.StatusCode != http.StatusOK {
		return nil, errDialFailed
	}
	limit.N = 1<<63 - 1
	return &bufferedConn{c, buf}, nil
}

func (u *Upstream) socks(c net.Conn, host, port string) error {
	// Advertise exactly one method. A configured password must never be
	// silently downgraded to anonymous access.
	method := byte(0)
	if u.user != nil {
		method = 2
	}
	exchange := func(request []byte, version, result byte) bool {
		var reply [2]byte
		if _, err := c.Write(request); err != nil {
			return false
		}
		_, err := io.ReadFull(c, reply[:])
		return err == nil && reply == [2]byte{version, result}
	}
	if !exchange([]byte{5, 1, method}, 5, method) {
		return errDialFailed
	}
	if u.user != nil {
		user, pass := u.user, u.pass
		auth := append([]byte{1, byte(len(user))}, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		defer clear(auth)
		if !exchange(auth, 1, 0) {
			return errDialFailed
		}
	}
	// Parse literals without a resolver. Keep the original address family
	// and delegate DNS names to the proxy for both socks5 and socks5h.
	req := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			addr := ip.As4()
			req = append(append(req, 1), addr[:]...)
		} else {
			addr := ip.As16()
			req = append(append(req, 4), addr[:]...)
		}
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	n, _ := strconv.Atoi(port)
	if !exchange(binary.BigEndian.AppendUint16(req, uint16(n)), 5, 0) {
		return errDialFailed
	}
	var addr [2]byte
	if _, err := io.ReadFull(c, addr[:]); err != nil || addr[0] != 0 {
		return errDialFailed
	}
	switch addr[1] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		if _, err := io.ReadFull(c, addr[:1]); err != nil || addr[0] == 0 {
			return errDialFailed
		}
		n = int(addr[0])
	default:
		return errDialFailed
	}
	_, err := io.CopyN(io.Discard, c, int64(n+2))
	return err
}
