package websso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"github.com/coder/websocket"
)

const (
	terminalFrameLimit        = 128 << 10
	terminalCloseDrainTimeout = 500 * time.Millisecond
)

var errTerminalRenewalUnsupported = errors.New("terminal node does not support authorization renewal; upgrade the node agent and reconnect")

type terminalStream interface {
	Send(protocol.TerminalMessage) error
	Receive() (protocol.TerminalMessage, error)
	Close() error
}

// The dialer is private and initialized only to openTerminal in production.
// Tests replace the node stream, never the browser or control authentication.
type terminalDialer func(context.Context, streamToken, Identity, string, protocol.TerminalRequest) (terminalStream, time.Time, error)

type terminalPolicy struct {
	openTimeout, writeTimeout, checkInterval, checkTimeout, idleTimeout time.Duration
}

func defaultTerminalPolicy() terminalPolicy {
	return terminalPolicy{5 * time.Second, 2 * time.Second, 2 * time.Second, 5 * time.Second, 5 * time.Minute}
}

func (s *Server) cancelTerminals(v *session) {
	s.mu.Lock()
	cancels := v.terminals
	v.terminals = nil
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (s *Server) registerTerminal(v *session, cancel context.CancelFunc) (Identity, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[v.id] != v || !s.now().Before(v.expires) || len(v.terminals) >= 2 {
		return Identity{}, nil, false
	}
	if v.terminals == nil {
		v.terminals = make(map[string]context.CancelFunc)
	}
	id := random()
	v.terminals[id] = cancel
	return v.identity, func() {
		s.mu.Lock()
		delete(v.terminals, id)
		s.mu.Unlock()
	}, true
}

func (s *Server) terminalStream(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/sandboxes/"), "/terminal-stream")
	if r.Method != http.MethodGet || !protocol.ValidID(id) || r.URL.RawQuery != "" {
		fail(w, 400, "invalid terminal stream request")
		return
	}
	// A WebSocket GET needs its own exact origin check, in addition to its
	// cookie-bound CSRF first frame. No token is carried in URLs or protocols.
	if r.Header.Get("Origin") != s.cfg.PublicOrigin || r.Header.Get("Sec-WebSocket-Protocol") != "" {
		fail(w, 403, "terminal origin or protocol denied")
		return
	}
	v := s.getSession(r)
	if v == nil {
		fail(w, 401, "SSO login required")
		return
	}
	s.mu.Lock()
	end := v.absoluteExpires
	if end.IsZero() || s.cfg.SessionIdleTTLSeconds == 0 {
		end = v.expires
	}
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(r.Context(), end)
	defer cancel()
	bound, unregister, ok := s.registerTerminal(v, cancel)
	if !ok {
		fail(w, 429, "terminal session limit or expired session")
		return
	}
	defer unregister()
	if !checkProjectHeader(w, r, bound.Project) {
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(terminalFrameLimit)
	stopClose := context.AfterFunc(ctx, func() { _ = c.CloseNow() })
	defer stopClose()
	var open struct {
		Type string `json:"type"`
		CSRF string `json:"csrf"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	openCtx, stopOpen := context.WithTimeout(ctx, s.terminalPolicy.openTimeout)
	err = readTerminalJSON(openCtx, c, &open)
	stopOpen()
	request := protocol.TerminalRequest{Cols: open.Cols, Rows: open.Rows}
	if err != nil || open.Type != "open" || !equal(open.CSRF, v.csrf) || request.Validate() != nil {
		writeTerminalUnknown(c, s.terminalPolicy.writeTimeout)
		return
	}
	checkCtx, stopCheck := context.WithTimeout(ctx, s.terminalPolicy.checkTimeout)
	identity, err := s.streamIdentity(checkCtx, v, bound.Project)
	stopCheck()
	if identity.Subject != "" && identity.Subject != bound.Subject {
		s.remove(v.id)
		return
	}
	if err != nil || identity != bound || (identity.Role != "owner" && identity.Role != "operator") {
		writeTerminalUnknown(c, s.terminalPolicy.writeTimeout)
		return
	}
	// Revalidation is a per-channel lease, not an authentication cache for HTTP
	// requests. It runs independently of keystrokes; the first error closes the
	// channel. With production timings the maximum check gap is 2s + 5s.
	// Instance use is checked by the fresh connection grant below; subsequent
	// share revocation closes it through node policy and transport.Revoke. Keep
	// the watchdog on the bounded identity projection, outside resource DB work.
	var workers sync.WaitGroup
	workers.Add(1)
	go func() { defer workers.Done(); s.watchTerminalIdentity(ctx, v, bound, cancel) }()
	defer func() { cancel(); workers.Wait() }()
	connectTimer := time.AfterFunc(15*time.Second, cancel)
	stream, expires, err := s.dialTerminal(ctx, s.streamToken(v), identity, id, request)
	onTime := connectTimer.Stop()
	if err != nil || stream == nil || !onTime || ctx.Err() != nil {
		if stream != nil {
			_ = stream.Close()
		}
		if errors.Is(err, errTerminalRenewalUnsupported) {
			writeTerminalError(c, s.terminalPolicy.writeTimeout, errTerminalRenewalUnsupported.Error())
		} else {
			writeTerminalUnknown(c, s.terminalPolicy.writeTimeout)
		}
		return
	}
	defer stream.Close()
	if !s.now().Before(expires) {
		writeTerminalUnknown(c, s.terminalPolicy.writeTimeout)
		return
	}
	stopStream := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopStream()
	activity := &terminalActivity{last: time.Now(), wake: make(chan struct{}, 1)}
	workers.Add(1)
	go func() { defer workers.Done(); activity.watch(ctx, s.terminalPolicy.idleTimeout, cancel) }()
	// One reader and one writer per side, without unbounded queues. Backpressure
	// is capped by frame limits and write deadlines; failed input is never replayed.
	out := make(chan protocol.TerminalMessage)
	workers.Add(2)
	go func() {
		defer workers.Done()
		defer cancel()
		for {
			var message protocol.TerminalMessage
			if readTerminalJSON(ctx, c, &message) != nil || message.ValidateInput() != nil {
				return
			}
			if ctx.Err() != nil || !s.now().Before(s.expiry(v)) {
				return
			}
			stopWrite := time.AfterFunc(s.terminalPolicy.writeTimeout, func() { cancel(); _ = stream.Close() })
			err := stream.Send(message)
			onTime := stopWrite.Stop()
			if err != nil || !onTime || message.Type == "close" {
				return
			}
			if message.Type == "input" && len(message.Data) > 0 {
				activity.touch()
			}
		}
	}()
	go func() {
		defer workers.Done()
		for {
			message, err := stream.Receive()
			if err != nil || !validTerminalOutput(message) {
				cancel()
				return
			}
			select {
			case out <- message:
			case <-ctx.Done():
				return
			}
			if message.Type == "exit" {
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return // The browser treats close without a completed exit as Unknown.
		case message := <-out:
			writeCtx, stopWrite := context.WithTimeout(ctx, s.terminalPolicy.writeTimeout)
			err := writeTerminalJSON(writeCtx, c, message)
			stopWrite()
			if err != nil || message.Type == "exit" {
				return
			}
			if message.Type == "output" && len(message.Data) > 0 {
				activity.touch()
			}
		}
	}
}

// Only successfully delivered terminal bytes count as activity. The timestamp
// is kept separately from wakeups so coalescing cannot lose recent activity.
type terminalActivity struct {
	mu   sync.Mutex
	last time.Time
	wake chan struct{}
}

func (a *terminalActivity) touch() {
	a.mu.Lock()
	a.last = time.Now()
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *terminalActivity) watch(ctx context.Context, timeout time.Duration, cancel context.CancelFunc) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-a.wake:
		}
		a.mu.Lock()
		remaining := timeout - time.Since(a.last)
		a.mu.Unlock()
		if remaining <= 0 {
			cancel()
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(remaining)
	}
}

func (s *Server) streamIdentity(ctx context.Context, v *session, project string) (Identity, error) {
	token, err := s.sessionToken(ctx, v)
	if err != nil {
		return Identity{}, err
	}
	return s.identity(ctx, token, project)
}

func (s *Server) watchTerminalIdentity(ctx context.Context, v *session, bound Identity, cancel context.CancelFunc) {
	ticker := time.NewTicker(s.terminalPolicy.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, stop := context.WithTimeout(ctx, s.terminalPolicy.checkTimeout)
			identity, err := s.streamIdentity(checkCtx, v, bound.Project)
			stop()
			if identity.Subject != "" && identity.Subject != bound.Subject {
				s.remove(v.id)
				return
			}
			if err != nil || identity != bound || !s.now().Before(s.expiry(v)) {
				cancel()
				return
			}
		}
	}
}

func readTerminalJSON(ctx context.Context, c *websocket.Conn, target any) error {
	kind, raw, err := c.Read(ctx)
	if err != nil {
		return err
	}
	if kind != websocket.MessageText {
		return errors.New("terminal requires text JSON frames")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("terminal frame trailing content")
	}
	return nil
}

func writeTerminalJSON(ctx context.Context, c *websocket.Conn, message protocol.TerminalMessage) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return c.Write(ctx, websocket.MessageText, raw)
}

func writeTerminalUnknown(c *websocket.Conn, timeout time.Duration) {
	writeTerminalError(c, timeout, "terminal unavailable or authorization changed; do not replay input")
}

func writeTerminalError(c *websocket.Conn, timeout time.Duration, message string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = writeTerminalJSON(ctx, c, protocol.TerminalMessage{Type: "exit", State: "unknown", ExitCode: -1, Error: message})
}

func validTerminalOutput(m protocol.TerminalMessage) bool {
	if m.Cols != 0 || m.Rows != 0 || len(m.Data) > protocol.MaxTerminalInput || len(m.Error) > 4096 {
		return false
	}
	switch m.Type {
	case "ready":
		return len(m.Data) == 0 && m.State == "" && m.Error == "" && m.ExitCode == 0
	case "output":
		return m.State == "" && m.Error == "" && m.ExitCode == 0
	case "exit":
		return len(m.Data) == 0 && (m.State == "completed" || m.State == "unknown")
	}
	return false
}

type ownedTerminal struct {
	*transport.TerminalStream
	client *transport.Client
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// drainClientTCP intentionally uses a bounded context.Background() timeout so
// that even if the caller's request context was already canceled, closed
// userspace TCP streams still have a brief window to flush their FIN before
// tearing down the WireGuard/DERP client.
func drainClientTCP(client *transport.Client) {
	if client == nil {
		return
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), terminalCloseDrainTimeout)
	defer cancel()
	_ = client.DrainTCP(drainCtx)
}

func (t *ownedTerminal) Close() error {
	t.once.Do(func() {
		t.cancel()
		_ = t.TerminalStream.Close()
		<-t.done
		drainClientTCP(t.client)
		_ = t.client.Close()
	})
	return nil
}

func (s *Server) openTerminal(ctx context.Context, current streamToken, identity Identity, id string, request protocol.TerminalRequest) (terminalStream, time.Time, error) {
	token, err := current(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	peer := transport.NewClient("")
	success := false
	defer func() {
		if !success {
			drainClientTCP(peer)
			_ = peer.Close()
		}
	}()
	raw, _ := json.Marshal(protocol.ConnectionRequest{SandboxID: id, Action: "exec", SourcePeerKey: peer.PeerKey()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+"/v1/connections", bytes.NewReader(raw))
	if err != nil {
		return nil, time.Time{}, errors.New("terminal grant unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", identity.Project)
	req.Header.Set("Content-Type", "application/json")
	response, err := s.controlClient.Do(req)
	if err != nil {
		return nil, time.Time{}, errors.New("terminal grant unavailable")
	}
	defer response.Body.Close()
	var connection protocol.Connection
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
	if response.StatusCode != http.StatusCreated || readErr != nil || len(responseBody) > 32768 || json.Unmarshal(responseBody, &connection) != nil {
		return nil, time.Time{}, errors.New("terminal grant denied or unavailable")
	}
	// The pinned control TLS response is authoritative. The node verifies the
	// signature; these checks bind the local deadline and requested target too.
	var grant protocol.Grant
	payload, err := base64.RawURLEncoding.DecodeString(connection.Grant.Payload)
	if err != nil || len(connection.Grant.Payload) > 16384 || len(connection.Grant.Signature) != 86 || json.Unmarshal(payload, &grant) != nil || grant.Actor != identity.Subject || grant.Project != identity.Project || grant.TargetSandboxID != id || grant.SourcePeerKey != peer.PeerKey() || grant.Action != "exec" || grant.ServiceID != "" || grant.LinkID != "" || grant.SourceNodeID != "" || grant.SourceSandboxID != "" || grant.SourceGeneration != 0 || grant.TargetGeneration < 1 || !protocol.ValidID(grant.TargetNodeID) || !protocol.ValidID(grant.ID) || grant.PolicyRevision < 1 || authz.ValidateGrantTime(grant, s.now()) != nil {
		return nil, time.Time{}, errors.New("terminal grant mismatch")
	}
	peer.SetAddress(connection.Address)
	stream, err := peer.Terminal(ctx, connection.Grant, request)
	if err != nil {
		return nil, time.Time{}, errors.New("terminal node unavailable")
	}
	if !stream.Renewable() {
		_ = stream.Close()
		return nil, time.Time{}, errTerminalRenewalUnsupported
	}
	renewCtx, cancel := context.WithCancel(ctx)
	owned := &ownedTerminal{TerminalStream: stream, client: peer, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(owned.done)
		_ = transport.MaintainTerminalAuthorization(renewCtx, stream, connection.Grant, func(checkCtx context.Context) (protocol.SignedGrant, error) {
			latest, err := current(checkCtx)
			if err != nil {
				return protocol.SignedGrant{}, err
			}
			return s.renewTerminalGrant(checkCtx, latest, grant)
		})
	}()
	success = true
	return owned, grant.ExpiresAt, nil
}

func (s *Server) renewTerminalGrant(ctx context.Context, token string, grant protocol.Grant) (protocol.SignedGrant, error) {
	var renewed protocol.SignedGrant
	body, _ := json.Marshal(map[string]string{"source_peer_key": grant.SourcePeerKey})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControlURL+"/v1/connections/"+grant.ID+"/renew", bytes.NewReader(body))
	if err != nil {
		return renewed, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HBX-Project", grant.Project)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.controlClient.Do(req)
	if err != nil {
		return renewed, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401, 403, 404, 409:
		return renewed, fmt.Errorf("%w: terminal renewal denied", transport.ErrTerminalAuthorizationDenied)
	case http.StatusOK:
	default:
		return renewed, errors.New("terminal renewal unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	if err != nil {
		return renewed, err
	}
	if len(raw) > 32768 || json.Unmarshal(raw, &renewed) != nil {
		return renewed, fmt.Errorf("%w: invalid terminal renewal response", transport.ErrTerminalAuthorizationDenied)
	}
	return renewed, nil
}
