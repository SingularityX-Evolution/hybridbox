package egress

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Config's resolver/dialer hooks are for controlled tests and embedding. Do not
// expose them, proxy targets, or deny-policy changes to untrusted VM callers.
type Config struct {
	localityVerified  bool
	Upstream          *Upstream
	Policy            *protocol.NetworkPolicy
	Listen            string
	Listener          net.Listener
	DenyHosts         []string
	DenyPrefixes      []netip.Prefix
	Resolver          Resolver
	Dialer            Dialer
	MaxConnections    int
	ConnectTimeout    time.Duration
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	RequestTimeout    time.Duration
	TunnelLifetime    time.Duration
	MaxRequestBytes   int64
	Audit             func(Event)
	// Admit reserves an incoming stream after the private listener is validated.
	Admit func() (func(), error)
}

// Event excludes credentials, request headers, URL paths, query strings, and
// upstream error text. Audit must return promptly and be concurrency-safe.
type Event struct {
	Method   string        `json:"method"`
	Host     string        `json:"host,omitempty"`
	Port     string        `json:"port,omitempty"`
	Outcome  string        `json:"outcome"`
	Reason   string        `json:"reason,omitempty"`
	Duration time.Duration `json:"duration"`
}
type Server struct {
	cfg            Config
	ctx            context.Context
	cancel         context.CancelFunc
	listener       net.Listener
	http           *http.Server
	transport      *http.Transport
	slots          chan struct{}
	mu             sync.Mutex
	connections    map[*trackedConn]struct{}
	closing        bool
	closeOnce      sync.Once
	done           chan struct{}
	localAddresses func() ([]netip.Addr, error)
}

func normalize(c Config) (Config, error) {
	if c.Policy != nil {
		if err := c.Policy.Validate(); err != nil {
			return c, err
		}
		cloned := *c.Policy
		cloned.L4Allowlist = append([]protocol.L4Endpoint(nil), cloned.L4Allowlist...)
		c.Policy = &cloned
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:0"
	}
	if c.Listener == nil {
		h, p, e := net.SplitHostPort(c.Listen)
		if e != nil || h != "127.0.0.1" || p == "" {
			return c, errors.New("egress proxy may listen only on explicit 127.0.0.1")
		}
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 32
	}
	if c.MaxConnections < 1 || c.MaxConnections > 256 {
		return c, errors.New("invalid proxy connection bound")
	}
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = 10 * time.Second
	}
	if c.ReadHeaderTimeout == 0 {
		c.ReadHeaderTimeout = 10 * time.Second
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 30 * time.Second
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = 10 * time.Minute
	}
	if c.TunnelLifetime == 0 {
		c.TunnelLifetime = 30 * time.Minute
	}
	for _, d := range []time.Duration{c.ConnectTimeout, c.ReadHeaderTimeout, c.IdleTimeout, c.RequestTimeout, c.TunnelLifetime} {
		if d <= 0 || d > time.Hour {
			return c, errors.New("proxy deadlines must be positive and at most one hour")
		}
	}
	if c.MaxRequestBytes == 0 {
		c.MaxRequestBytes = 64 << 20
	}
	if c.MaxRequestBytes < 1 || c.MaxRequestBytes > 1<<30 {
		return c, errors.New("invalid proxy request size bound")
	}
	if c.Resolver == nil {
		c.Resolver = net.DefaultResolver
	}
	if c.Dialer == nil {
		c.Dialer = &net.Dialer{Timeout: c.ConnectTimeout, KeepAlive: 30 * time.Second}
	}
	if len(c.DenyHosts) > 32 || len(c.DenyPrefixes) > 256 {
		return c, errors.New("proxy deny policy is too large")
	}
	names := make([]string, 0, len(c.DenyHosts))
	for _, v := range c.DenyHosts {
		n, e := hostname(strings.TrimPrefix(v, "."))
		if e != nil {
			return c, errors.New("invalid protected hostname")
		}
		names = append(names, n)
	}
	c.DenyHosts = names
	c.DenyPrefixes = append([]netip.Prefix(nil), c.DenyPrefixes...)
	for _, p := range c.DenyPrefixes {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return c, errors.New("invalid protected prefix")
		}
	}
	return c, nil
}

// Start takes ownership of a supplied private Unix listener only on success.
// A nil Listener creates the validated loopback TCP listener instead.
func Start(parent context.Context, c Config) (*Server, error) {
	if c.Policy != nil && c.Policy.EgressMode.Tunnel() {
		return nil, errors.New("creator egress requires authenticated transport")
	}
	c, e := normalize(c)
	if e != nil {
		return nil, e
	}
	l := c.Listener
	if l != nil {
		if e = validateUnixListener(l); e != nil {
			return nil, e
		}
	} else {
		l, e = net.Listen("tcp4", c.Listen)
		if e != nil {
			return nil, e
		}
	}
	return serve(parent, c, l), nil
}

func serve(parent context.Context, c Config, l net.Listener) *Server {
	ctx, cancel := context.WithCancel(parent)
	s := &Server{cfg: c, ctx: ctx, cancel: cancel, listener: l, slots: make(chan struct{}, c.MaxConnections), connections: map[*trackedConn]struct{}{}, done: make(chan struct{}), localAddresses: interfaceAddresses}
	s.transport = &http.Transport{Proxy: nil, DialContext: s.dial, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10, MaxConnsPerHost: c.MaxConnections, TLSHandshakeTimeout: c.ConnectTimeout}
	s.http = &http.Server{Handler: s, ReadHeaderTimeout: c.ReadHeaderTimeout, ReadTimeout: c.RequestTimeout, WriteTimeout: c.RequestTimeout, IdleTimeout: c.IdleTimeout, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { defer close(s.done); _ = s.http.Serve(&limitedListener{Listener: l, server: s}); s.cancel() }()
	go func() { <-ctx.Done(); _ = s.Close() }()
	return s
}
func (s *Server) Addr() string { return s.listener.Addr().String() }
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.mu.Lock()
		s.closing = true
		conns := make([]*trackedConn, 0, len(s.connections))
		for c := range s.connections {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		_ = s.http.Close()
		_ = s.listener.Close()
		s.transport.CloseIdleConnections()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return nil
}

type trackedConn struct {
	net.Conn
	server  *Server
	slot    bool
	release func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	var e error
	c.once.Do(func() {
		e = c.Conn.Close()
		c.server.mu.Lock()
		delete(c.server.connections, c)
		c.server.mu.Unlock()
		if c.release != nil {
			c.release()
		}
		if c.slot {
			<-c.server.slots
		}
	})
	return e
}
func (s *Server) track(c net.Conn, slot bool) net.Conn {
	return s.trackWithRelease(c, slot, nil)
}
func (s *Server) trackWithRelease(c net.Conn, slot bool, release func()) net.Conn {
	tracked := &trackedConn{Conn: c, server: s, slot: slot, release: release}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = c.Close()
		if release != nil {
			release()
		}
		if slot {
			<-s.slots
		}
		return c
	}
	s.connections[tracked] = struct{}{}
	s.mu.Unlock()
	return tracked
}

type limitedListener struct {
	net.Listener
	server *Server
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.server.slots <- struct{}{}:
	case <-l.server.ctx.Done():
		return nil, net.ErrClosed
	}
	c, e := l.Listener.Accept()
	if e != nil {
		<-l.server.slots
		return nil, e
	}
	var release func()
	if admit := l.server.cfg.Admit; admit != nil {
		release, e = admit()
		if e != nil {
			_ = c.Close()
			<-l.server.slots
			return nil, e
		}
	}
	return &mixedConn{Conn: l.server.trackWithRelease(c, true, release), server: l.server}, nil
}
func (s *Server) audit(start time.Time, method, host, port, outcome, reason string) {
	if s.cfg.Audit != nil {
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect:
		default:
			method = "OTHER"
		}
		s.cfg.Audit(Event{Method: method, Host: host, Port: port, Outcome: outcome, Reason: reason, Duration: time.Since(start)})
	}
}
func reasonFor(e error) string {
	var p *policyError
	if errors.As(e, &p) {
		return p.reason
	}
	var timeout net.Error
	if errors.Is(e, context.DeadlineExceeded) || errors.As(e, &timeout) && timeout.Timeout() {
		return "deadline"
	}
	if errors.Is(e, context.Canceled) {
		return "cancelled"
	}
	return "upstream_unavailable"
}
func (s *Server) reject(w http.ResponseWriter, start time.Time, method, host, port string, e error) {
	reason := reasonFor(e)
	s.audit(start, method, host, port, "denied", reason)
	status, code := http.StatusBadGateway, "upstream_dial_failed"
	var p *policyError
	if errors.As(e, &p) {
		status, code = http.StatusForbidden, "egress_denied"
	}
	proxyError(w, status, code, "Outbound request refused: "+reason+"\n")
}

func proxyError(w http.ResponseWriter, status int, code, body string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	w.Header().Set("X-HBX-Egress-Error", code)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.ProtoMajor != 1 {
		s.reject(w, start, r.Method, "", "", denied("protocol_denied"))
		return
	}
	if r.Method == http.MethodConnect {
		s.connect(w, r, start)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		s.reject(w, start, r.Method, "", "", denied("method_denied"))
		return
	}
	if r.URL == nil || r.URL.Scheme != "http" || r.URL.Opaque != "" || r.URL.User != nil || r.URL.Fragment != "" || r.URL.Host == "" {
		s.reject(w, start, r.Method, "", "", denied("invalid_target"))
		return
	}
	host, port, e := s.authority(r.URL.Host, "80")
	if e != nil {
		s.reject(w, start, r.Method, "", "", e)
		return
	}
	requestHost, requestPort, e := s.authority(r.Host, "80")
	if e != nil || host != requestHost || port != requestPort {
		s.reject(w, start, r.Method, host, port, denied("host_mismatch"))
		return
	}
	if port != "80" && !exactEndpoint(s.cfg.Policy, host, port) {
		s.reject(w, start, r.Method, host, port, denied("port_denied"))
		return
	}
	if r.Header.Get("Upgrade") != "" || hasToken(r.Header.Values("Connection"), "upgrade") {
		s.reject(w, start, r.Method, host, port, denied("upgrade_denied"))
		return
	}
	if r.ContentLength > s.cfg.MaxRequestBytes {
		s.reject(w, start, r.Method, host, port, denied("request_too_large"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()
	capturedHeaders := &responseHeaders{}
	ctx = context.WithValue(ctx, responseHeadersKey{}, capturedHeaders)
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	stripHopHeaders(out.Header)
	out.Trailer = nil
	out.TransferEncoding = nil
	out.Close = true
	target := net.JoinHostPort(host, port)
	out.URL.Host = target
	out.Host = target
	if r.Body != nil {
		out.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	}
	response, e := s.transport.RoundTrip(out)
	if e != nil {
		s.reject(w, start, r.Method, host, port, e)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusSwitchingProtocols {
		s.reject(w, start, r.Method, host, port, denied("upgrade_denied"))
		return
	}
	if e = capturedHeaders.strip(response.Header); e != nil {
		s.reject(w, start, r.Method, host, port, e)
		return
	}
	stripHopHeaders(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	var dst io.Writer = w
	// Flush streaming responses promptly, including small event-stream chunks
	// that would otherwise remain buffered until the upstream closes.
	if response.ContentLength < 0 {
		stream := streamWriter{w, http.NewResponseController(w)}
		if err := stream.controller.Flush(); err != nil {
			return
		}
		dst = stream
	}
	_, e = io.Copy(dst, response.Body)
	if e != nil {
		s.audit(start, r.Method, host, port, "interrupted", reasonFor(e))
		return
	}
	// RoundTrip deliberately does not follow redirects. A client following a
	// Location must submit a new request and pass target validation again.
	s.audit(start, r.Method, host, port, "forwarded", "")
}

type streamWriter struct {
	dst        io.Writer
	controller *http.ResponseController
}

func (s streamWriter) Write(p []byte) (int, error) {
	n, err := s.dst.Write(p)
	if err == nil {
		err = s.controller.Flush()
	}
	return n, err
}

func hasToken(values []string, want string) bool {
	for _, v := range values {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), want) {
				return true
			}
		}
	}
	return false
}
func stripHopHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for _, key := range strings.Split(value, ",") {
			h.Del(strings.TrimSpace(key))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(key)
	}
	// A guest cannot impersonate the host or a trusted reverse proxy.
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP"} {
		h.Del(key)
	}
}
func (s *Server) connect(w http.ResponseWriter, r *http.Request, start time.Time) {
	diag.Mark(s.ctx, "connect")
	established := false
	defer func() {
		if !established {
			diag.Record(s.ctx, "proxy_handshake", start, errors.New("CONNECT incomplete"), 0)
		}
	}()
	if r.URL == nil || r.URL.Scheme != "" || r.URL.Opaque != "" || r.URL.User != nil || r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.ContentLength > 0 || len(r.TransferEncoding) != 0 {
		s.reject(w, start, r.Method, "", "", denied("invalid_target"))
		return
	}
	host, port, e := s.authority(r.RequestURI, "")
	if e != nil {
		s.reject(w, start, r.Method, "", "", e)
		return
	}
	h, p, e := s.authority(r.Host, "")
	if e != nil || h != host || p != port {
		s.reject(w, start, r.Method, host, port, denied("host_mismatch"))
		return
	}
	urlHost, urlPort, err := s.authority(r.URL.Host, "")
	if err != nil || urlHost != host || urlPort != port {
		s.reject(w, start, r.Method, host, port, denied("host_mismatch"))
		return
	}
	if port != "443" && !exactEndpoint(s.cfg.Policy, host, port) {
		s.reject(w, start, r.Method, host, port, denied("port_denied"))
		return
	}
	upstream, e := s.dial(r.Context(), "tcp", net.JoinHostPort(host, port))
	if e != nil {
		s.reject(w, start, r.Method, host, port, e)
		return
	}
	defer upstream.Close()
	defer diag.Mark(s.ctx, "target_close")
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		s.reject(w, start, r.Method, host, port, denied("protocol_denied"))
		return
	}
	client, buffer, e := hijacker.Hijack()
	if e != nil {
		s.audit(start, r.Method, host, port, "interrupted", "hijack_failed")
		return
	}
	defer client.Close()
	deadline := time.Now().Add(s.cfg.TunnelLifetime)
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	if _, e = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	if e = buffer.Flush(); e != nil {
		return
	}
	established = true
	diag.Record(s.ctx, "connect_ok", start, nil, 0)
	// Buffered bytes may already include the first TLS record; keep them. No
	// interception, certificate minting or upstream TLS handshake occurs here.
	done := make(chan error, 2)
	go func() { _, e := io.Copy(upstream, buffer); done <- e }()
	go func() { _, e := io.Copy(client, upstream); done <- e }()
	first := <-done
	diag.Record(s.ctx, "proxy_copy", start, first, 0)
	_ = client.Close()
	_ = upstream.Close()
	<-done
	reason := ""
	outcome := "tunnel_closed"
	if first != nil {
		reason = reasonFor(first)
		outcome = "interrupted"
	}
	s.audit(start, r.Method, host, port, outcome, reason)
}
