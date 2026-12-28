package websso

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"github.com/coder/websocket"
)

type testTerminal struct {
	input  chan protocol.TerminalMessage
	output chan protocol.TerminalMessage
	closed chan struct{}
	once   sync.Once
	stall  atomic.Bool
}

func newTestTerminal() *testTerminal {
	return &testTerminal{input: make(chan protocol.TerminalMessage, 32), output: make(chan protocol.TerminalMessage, 32), closed: make(chan struct{})}
}
func (s *testTerminal) Send(m protocol.TerminalMessage) error {
	if s.stall.Load() {
		<-s.closed
		return io.EOF
	}
	select {
	case s.input <- m:
		return nil
	case <-s.closed:
		return io.EOF
	}
}
func (s *testTerminal) Receive() (protocol.TerminalMessage, error) {
	select {
	case m := <-s.output:
		return m, nil
	case <-s.closed:
		return protocol.TerminalMessage{}, io.EOF
	}
}
func (s *testTerminal) Close() error { s.once.Do(func() { close(s.closed) }); return nil }

type terminalFixture struct {
	*fixture
	server   *httptest.Server
	cookie   *http.Cookie
	csrf     string
	streams  chan *testTerminal
	dials    atomic.Int32
	grantTTL time.Duration
}

func setupTerminal(t *testing.T) *terminalFixture {
	f := &terminalFixture{fixture: setup(t), streams: make(chan *testTerminal, 8), grantTTL: time.Minute}
	f.cookie, f.csrf = f.login("alice")
	f.s.terminalPolicy.checkInterval = time.Hour // tests enable short explicit renewals where needed.
	f.s.dialTerminal = func(ctx context.Context, current streamToken, identity Identity, id string, req protocol.TerminalRequest) (terminalStream, time.Time, error) {
		if token, err := current(ctx); err != nil || token == "" || identity.Subject != "alice" || id != "sbx-test" || req.Validate() != nil {
			return nil, time.Time{}, errors.New("invalid authenticated dial")
		}
		f.dials.Add(1)
		stream := newTestTerminal()
		stream.output <- protocol.TerminalMessage{Type: "ready"}
		f.streams <- stream
		return stream, time.Now().Add(f.grantTTL), nil
	}
	f.server = httptest.NewServer(f.s.Handler())
	t.Cleanup(f.server.Close)
	return f
}

func (f *terminalFixture) dial(cookie *http.Cookie, origin, suffix string) (*websocket.Conn, *http.Response, error) {
	headers := http.Header{"Origin": []string{origin}}
	if cookie != nil {
		headers.Set("Cookie", cookie.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+"/api/sandboxes/sbx-test/terminal-stream"+suffix, &websocket.DialOptions{HTTPHeader: headers, Host: f.s.origin.Host})
}

func (f *terminalFixture) connect(t *testing.T) (*websocket.Conn, *testTerminal) {
	t.Helper()
	c, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	writeWS(t, c, map[string]any{"type": "open", "csrf": f.csrf, "cols": 100, "rows": 30})
	if m := readWS(t, c); m.Type != "ready" {
		t.Fatalf("not ready: %+v", m)
	}
	return c, <-f.streams
}

func writeWS(t *testing.T, c *websocket.Conn, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatal(err)
	}
}
func readWS(t *testing.T, c *websocket.Conn) protocol.TerminalMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var m protocol.TerminalMessage
	if err := readTerminalJSON(ctx, c, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
func waitTerminalClosed(t *testing.T, c *websocket.Conn, stream *testTerminal) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		_, _, err := c.Read(ctx)
		if err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		t.Fatal("WebSocket did not close")
	}
	if stream != nil {
		select {
		case <-stream.closed:
		case <-time.After(time.Second):
			t.Fatal("node stream remained open")
		}
	}
}

func TestTerminalHandshakeRequiresSessionExactOriginAndCSRF(t *testing.T) {
	f := setupTerminal(t)
	for _, tc := range []struct {
		name, origin, suffix string
		cookie               *http.Cookie
		status               int
	}{
		{"anonymous", f.s.cfg.PublicOrigin, "", nil, 401},
		{"no-origin", "", "", f.cookie, 403},
		{"foreign-origin", "https://evil.example", "", f.cookie, 403},
		{"query-secret", f.s.cfg.PublicOrigin, "?token=not-allowed", f.cookie, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, r, err := f.dial(tc.cookie, tc.origin, tc.suffix)
			if c != nil {
				_ = c.CloseNow()
			}
			if err == nil || r == nil || r.StatusCode != tc.status {
				t.Fatalf("status=%v err=%v", r, err)
			}
		})
	}
	for _, first := range []any{
		map[string]any{"type": "open", "csrf": "wrong", "cols": 80, "rows": 24},
		map[string]any{"type": "open", "csrf": f.csrf, "cols": 0, "rows": 24},
		map[string]any{"type": "input", "csrf": f.csrf, "cols": 80, "rows": 24},
		map[string]any{"type": "open", "csrf": f.csrf, "cols": 80, "rows": 24, "command": "unauthorized"},
	} {
		c, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
		if err != nil {
			t.Fatal(err)
		}
		writeWS(t, c, first)
		if m := readWS(t, c); m.Type != "exit" || m.State != "unknown" {
			t.Fatalf("invalid handshake accepted: %+v", m)
		}
		waitTerminalClosed(t, c, nil)
	}
	if f.dials.Load() != 0 {
		t.Fatal("unauthorized handshake reached node")
	}
}

func TestTerminalViewerAndChangedIdentityCannotOpen(t *testing.T) {
	for _, role := range []string{"viewer", "owner"} {
		t.Run(role, func(t *testing.T) {
			f := setupTerminal(t)
			f.mu.Lock()
			f.controlRole = role
			f.mu.Unlock()
			if role == "viewer" {
				f.s.mu.Lock()
				f.s.sessions[f.cookie.Value].identity.Role = "viewer"
				f.s.mu.Unlock()
			}
			c, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
			if err != nil {
				t.Fatal(err)
			}
			writeWS(t, c, map[string]any{"type": "open", "csrf": f.csrf, "cols": 80, "rows": 24})
			if readWS(t, c).State != "unknown" {
				t.Fatal("changed identity accepted")
			}
			waitTerminalClosed(t, c, nil)
			if f.dials.Load() != 0 {
				t.Fatal("node dialed")
			}
		})
	}
}

type terminalRoundTripper func(*http.Request) (*http.Response, error)

func (f terminalRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTerminalIdentityTimeoutClosesWithoutBlockingInput(t *testing.T) {
	f := setupTerminal(t)
	f.s.terminalPolicy.checkInterval = 30 * time.Millisecond
	f.s.terminalPolicy.checkTimeout = 100 * time.Millisecond
	base := f.s.controlClient.Transport
	var blocked atomic.Bool
	entered := make(chan struct{}, 1)
	f.s.controlClient.Transport = terminalRoundTripper(func(r *http.Request) (*http.Response, error) {
		if blocked.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return base.RoundTrip(r)
	})
	c, stream := f.connect(t)
	blocked.Store(true)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no renewal")
	}
	writeWS(t, c, protocol.TerminalMessage{Type: "input", Data: []byte("k")})
	select {
	case m := <-stream.input:
		if string(m.Data) != "k" {
			t.Fatal(m)
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatal("input waited on identity query")
	}
	waitTerminalClosed(t, c, stream)
}

func TestTerminalGrantRequestUsesAuthenticatedPinnedControl(t *testing.T) {
	f := setupTerminal(t)
	var received protocol.ConnectionRequest
	var auth string
	// Real TLS and the production grant HTTP code run, but an invalid target
	// response must fail before any tailcat connection is attempted.
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/connections" || r.Method != http.MethodPost {
			t.Error("wrong grant route")
		}
		auth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
		}
		respond(w, http.StatusCreated, protocol.Connection{Address: "untrusted", Grant: protocol.SignedGrant{Payload: "invalid"}})
	}))
	defer control.Close()
	f.s.cfg.ControlURL = control.URL
	f.s.controlClient = control.Client()
	stream, _, err := f.s.openTerminal(context.Background(), fixedToken("verified-test-token"), Identity{Subject: "alice", Role: "operator", Project: "test-project"}, "sbx-test", protocol.TerminalRequest{Cols: 80, Rows: 24})
	if stream != nil || err == nil {
		t.Fatal("invalid grant accepted")
	}
	if auth != "Bearer verified-test-token" || received.SandboxID != "sbx-test" || received.Action != "exec" || !strings.HasPrefix(received.SourcePeerKey, "nodekey:") {
		t.Fatal("grant request lost identity binding")
	}
}

func TestTerminalRenewalUsesOriginalGrantAndSessionToken(t *testing.T) {
	for _, status := range []int{200, 401, 403, 404, 409, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "POST" || r.URL.Path != "/v1/connections/grant-original/renew" || r.Header.Get("Authorization") != "Bearer original-session-token" {
					t.Error("renewal changed authorization identity or grant")
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["source_peer_key"] != "original-peer" {
					t.Error("renewal lost its original peer binding")
				}
				respond(w, status, protocol.SignedGrant{Payload: "renewed", Signature: "signature"})
			}))
			defer control.Close()
			s := &Server{cfg: Config{ControlURL: control.URL}, controlClient: control.Client()}
			grant, err := s.renewTerminalGrant(context.Background(), "original-session-token", protocol.Grant{ID: "grant-original", SourcePeerKey: "original-peer"})
			permanent := status == 401 || status == 403 || status == 404 || status == 409
			if calls != 1 || errors.Is(err, transport.ErrTerminalAuthorizationDenied) != permanent {
				t.Fatalf("wrong renewal error classification: calls=%d error=%v", calls, err)
			}
			if status == 200 && (err != nil || grant.Payload != "renewed") || status != 200 && err == nil {
				t.Fatalf("unexpected renewal result: %+v %v", grant, err)
			}
		})
	}
}

func TestTerminalOldNodeReportsRequiredUpgrade(t *testing.T) {
	f := setupTerminal(t)
	f.s.dialTerminal = func(context.Context, streamToken, Identity, string, protocol.TerminalRequest) (terminalStream, time.Time, error) {
		return nil, time.Time{}, errTerminalRenewalUnsupported
	}
	c, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	writeWS(t, c, map[string]any{"type": "open", "csrf": f.csrf, "cols": 80, "rows": 24})
	message := readWS(t, c)
	if message.State != "unknown" || !strings.Contains(message.Error, "upgrade the node") {
		t.Fatalf("old node upgrade was not actionable: %+v", message)
	}
}

func TestTerminalCSPPreservesPolicyAndAddsExactWSSOrigin(t *testing.T) {
	f := setupTerminal(t)
	policy := "default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
	r := &http.Response{StatusCode: 200, Header: http.Header{"Content-Security-Policy": []string{policy}}}
	if err := f.s.proxy.ModifyResponse(r); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(policy, "connect-src 'self';", "connect-src 'self' wss://sandbox.example:9443;", 1)
	if r.Header.Get("Content-Security-Policy") != want {
		t.Fatal("CSP broadened or lost restrictions")
	}
}

func TestTerminalBytesResizeExitWithoutPerInputControlQueries(t *testing.T) {
	f := setupTerminal(t)
	c, stream := f.connect(t)
	f.mu.Lock()
	before := f.controlCalls
	f.mu.Unlock()
	for _, data := range [][]byte{[]byte("a"), []byte("b"), {0x03}, {0, 0xff}} {
		writeWS(t, c, protocol.TerminalMessage{Type: "input", Data: data})
		m := <-stream.input
		if string(m.Data) != string(data) {
			t.Fatal("input bytes changed")
		}
		stream.output <- protocol.TerminalMessage{Type: "output", Data: data}
		if got := readWS(t, c); string(got.Data) != string(data) {
			t.Fatal("output bytes changed")
		}
	}
	writeWS(t, c, protocol.TerminalMessage{Type: "resize", Cols: 123, Rows: 41})
	if got := <-stream.input; got.Type != "resize" || got.Cols != 123 || got.Rows != 41 {
		t.Fatal(got)
	}
	f.mu.Lock()
	after := f.controlCalls
	f.mu.Unlock()
	if before != after {
		t.Fatalf("keystrokes queried control: %d -> %d", before, after)
	}
	stream.output <- protocol.TerminalMessage{Type: "exit", State: "completed", ExitCode: 7}
	if got := readWS(t, c); got.State != "completed" || got.ExitCode != 7 {
		t.Fatal(got)
	}
	waitTerminalClosed(t, c, stream)
}

func TestTerminalLogoutExpiryShutdownAndIdleClose(t *testing.T) {
	for _, mode := range []string{"logout", "session-expiry", "server-close", "idle"} {
		t.Run(mode, func(t *testing.T) {
			f := setupTerminal(t)
			if mode == "session-expiry" {
				f.s.sessions[f.cookie.Value].expires = time.Now().Add(250 * time.Millisecond)
			}
			if mode == "idle" {
				f.s.terminalPolicy.idleTimeout = 250 * time.Millisecond
			}
			c, stream := f.connect(t)
			if mode == "logout" {
				w := f.request("POST", "/auth/logout", f.cookie, map[string]string{"Origin": f.s.cfg.PublicOrigin, "X-CSRF-Token": f.csrf})
				if w.Code != 200 {
					t.Fatal(w.Code)
				}
			}
			if mode == "server-close" {
				f.s.Close()
			}
			waitTerminalClosed(t, c, stream)
		})
	}
}

func TestTerminalActivityContinuesPastInitialGrantAndIdleWindow(t *testing.T) {
	for _, mode := range []string{"input", "output"} {
		t.Run(mode, func(t *testing.T) {
			f := setupTerminal(t)
			f.grantTTL = 120 * time.Millisecond
			f.s.terminalPolicy.idleTimeout = 200 * time.Millisecond
			c, stream := f.connect(t)
			ticker := time.NewTicker(40 * time.Millisecond)
			defer ticker.Stop()
			for range 10 {
				<-ticker.C
				if mode == "input" {
					writeWS(t, c, protocol.TerminalMessage{Type: "input", Data: []byte("x")})
					select {
					case m := <-stream.input:
						if string(m.Data) != "x" {
							t.Fatal("input changed")
						}
					case <-time.After(time.Second):
						t.Fatal("active input did not reach the same shell")
					}
				} else {
					stream.output <- protocol.TerminalMessage{Type: "output", Data: []byte("work")}
					if m := readWS(t, c); string(m.Data) != "work" {
						t.Fatal("active output lost")
					}
				}
			}
			if f.dials.Load() != 1 {
				t.Fatal("active terminal reopened its shell")
			}
			waitTerminalClosed(t, c, stream)
		})
	}
}

func TestTerminalResizeAndEmptyOutputCannotKeepIdleSessionAlive(t *testing.T) {
	for _, mode := range []string{"resize", "empty-output"} {
		t.Run(mode, func(t *testing.T) {
			f := setupTerminal(t)
			f.s.terminalPolicy.idleTimeout = 100 * time.Millisecond
			c, stream := f.connect(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				for {
					if _, _, err := c.Read(ctx); err != nil {
						return
					}
				}
			}()
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			deadline := time.NewTimer(400 * time.Millisecond)
			defer deadline.Stop()
			for {
				select {
				case <-closed:
					select {
					case <-stream.closed:
					case <-time.After(time.Second):
						t.Fatal("idle node stream left open")
					}
					return
				case <-deadline.C:
					t.Fatal("resize or empty output reset idle timeout")
				case <-ticker.C:
					if mode == "resize" {
						raw, _ := json.Marshal(protocol.TerminalMessage{Type: "resize", Cols: 80, Rows: 24})
						_ = c.Write(ctx, websocket.MessageText, raw)
					} else {
						select {
						case stream.output <- protocol.TerminalMessage{Type: "output"}:
						case <-stream.closed:
						}
					}
				}
			}
		})
	}
}

func TestCloseCancelsAllTerminalChannelsBeforeWaitingForHTTPAndJanitor(t *testing.T) {
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer bridge.Close()
	aCtx, aCancel := context.WithCancel(context.Background())
	bCtx, bCancel := context.WithCancel(context.Background())
	defer aCancel()
	defer bCancel()
	a := &session{id: "a", terminals: map[string]context.CancelFunc{"a-stream": aCancel}}
	b := &session{id: "b", terminals: map[string]context.CancelFunc{"b-stream": bCancel}}
	s := &Server{cfg: Config{Upstream: bridge.URL}, bridgeClient: bridge.Client(), stop: make(chan struct{}), done: make(chan struct{}), sessions: map[string]*session{"a": a, "b": b}}
	a.active.RLock() // A slow ordinary HTTP request must not retain B's terminal.
	closed := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	defer func() { close(s.done); a.active.RUnlock(); <-closed }()
	for _, ctx := range []context.Context{aCtx, bCtx} {
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("channel cancellation waited for janitor or another session")
		}
	}
	select {
	case <-closed:
		t.Fatal("test did not hold cleanup blocked")
	default:
	}
}

func TestTerminalPeriodicIdentityFailureClosesWithoutInput(t *testing.T) {
	for _, mode := range []string{"revoked", "outage", "changed-role", "node-revocation"} {
		t.Run(mode, func(t *testing.T) {
			f := setupTerminal(t)
			f.s.terminalPolicy.checkInterval = 40 * time.Millisecond
			f.s.terminalPolicy.checkTimeout = 100 * time.Millisecond
			c, stream := f.connect(t)
			f.mu.Lock()
			switch mode {
			case "revoked":
				f.revoked["alice"] = true
			case "outage":
				f.controlStatus = 503
			case "changed-role":
				f.controlRole = "viewer"
			}
			f.mu.Unlock()
			if mode == "node-revocation" {
				_ = stream.Close()
			}
			waitTerminalClosed(t, c, stream)
		})
	}
}

func TestTerminalRejectsMalformedBinaryAndOversizedFrames(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind websocket.MessageType
		raw  string
	}{
		{"binary", websocket.MessageBinary, `{}`},
		{"malformed", websocket.MessageText, `{`},
		{"trailing", websocket.MessageText, `{"type":"close"} {}`},
		{"unknown-field", websocket.MessageText, `{"type":"input","data":"YQ==","command":"no"}`},
		{"forged-exit", websocket.MessageText, `{"type":"exit","state":"completed","exit_code":0}`},
		{"oversized", websocket.MessageText, strings.Repeat("x", terminalFrameLimit+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupTerminal(t)
			c, stream := f.connect(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = c.Write(ctx, tc.kind, []byte(tc.raw))
			waitTerminalClosed(t, c, stream)
			if len(stream.input) != 0 {
				t.Fatal("invalid frame reached node")
			}
		})
	}
}

func TestTerminalOpenDeadlineAndTwoChannelLimit(t *testing.T) {
	f := setupTerminal(t)
	f.s.terminalPolicy.openTimeout = 100 * time.Millisecond
	a, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	c, r, err := f.dial(f.cookie, f.s.cfg.PublicOrigin, "")
	if c != nil {
		_ = c.CloseNow()
	}
	if err == nil || r.StatusCode != 429 {
		t.Fatal("third pending channel admitted")
	}
	waitTerminalClosed(t, a, nil)
	waitTerminalClosed(t, b, nil)
	deadline := time.Now().Add(time.Second)
	for {
		f.s.mu.Lock()
		count := len(f.s.sessions[f.cookie.Value].terminals)
		f.s.mu.Unlock()
		if count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired handshakes retained slots")
		}
		time.Sleep(time.Millisecond)
	}
	c, stream := f.connect(t)
	_ = c.CloseNow()
	select {
	case <-stream.closed:
	case <-time.After(time.Second):
		t.Fatal("browser disconnect retained node stream")
	}
}

func TestTerminalStalledNodeInputIsBoundedAndNeverRetried(t *testing.T) {
	f := setupTerminal(t)
	f.s.terminalPolicy.writeTimeout = 50 * time.Millisecond
	c, stream := f.connect(t)
	stream.stall.Store(true)
	writeWS(t, c, protocol.TerminalMessage{Type: "input", Data: []byte("once")})
	waitTerminalClosed(t, c, stream)
	if len(stream.input) != 0 {
		t.Fatal("stalled input retried")
	}
}

func TestTerminalSlowBrowserCannotRetainUnboundedOutput(t *testing.T) {
	f := setupTerminal(t)
	f.s.terminalPolicy.writeTimeout = 50 * time.Millisecond
	c, stream := f.connect(t)
	defer c.CloseNow()
	go func() {
		for {
			select {
			case stream.output <- protocol.TerminalMessage{Type: "output", Data: make([]byte, 64<<10)}:
			case <-stream.closed:
				return
			}
		}
	}()
	// Deliberately do not read the browser socket. A bounded write closes it.
	select {
	case <-stream.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("slow browser retained stream")
	}
}

func TestTransportClientDrainTCPSafeOnNilAndUnusedClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var nilClient *transport.Client
	if err := nilClient.DrainTCP(ctx); err != nil {
		t.Fatalf("nil client DrainTCP returned error: %v", err)
	}
	unused := transport.NewClient("")
	defer unused.Close()
	if err := unused.DrainTCP(ctx); err != nil {
		t.Fatalf("unused client DrainTCP returned error: %v", err)
	}
}

func fixedToken(token string) streamToken {
	return func(context.Context) (string, error) { return token, nil }
}
