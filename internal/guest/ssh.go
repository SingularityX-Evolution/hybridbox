package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type SSH struct{ endpoint protocol.GuestEndpoint }

func NewSSH(endpoint protocol.GuestEndpoint) *SSH { return &SSH{endpoint: endpoint} }
func (s *SSH) dial(ctx context.Context) (*ssh.Client, error) {
	return s.dialVerified(ctx, nil)
}
func (s *SSH) dialVerified(ctx context.Context, verified *managementIdentity) (*ssh.Client, error) {
	if s.endpoint.Address == "" || s.endpoint.User == "" || s.endpoint.KnownHostsPath == "" {
		return nil, errors.New("SSH endpoint or pinned host keys missing")
	}
	info, err := os.Lstat(s.endpoint.PrivateKeyPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("SSH key must be a private regular file")
	}
	raw, err := os.ReadFile(s.endpoint.PrivateKeyPath)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	hostKeys, err := knownhosts.New(s.endpoint.KnownHostsPath)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: s.endpoint.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKeys, Timeout: 15 * time.Second}
	var observed ssh.PublicKey
	if verified != nil {
		cfg.HostKeyCallback = func(host string, addr net.Addr, k ssh.PublicKey) error {
			if e := hostKeys(host, addr, k); e != nil {
				return e
			}
			if k.Type() != ssh.KeyAlgoED25519 {
				return errors.New("SSH access requires a pinned Ed25519 guest identity")
			}
			if observed == nil {
				observed = k
			}
			return nil
		}
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", s.endpoint.Address)
	if err != nil {
		return nil, err
	}
	stopHandshake := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopHandshake()
	// OpenSSH servers may offer several host keys. Negotiate only algorithms
	// whose public keys are actually pinned for this endpoint, rather than
	// choosing an unpinned RSA/ECDSA key before reaching the verifier.
	hostsRaw, err := os.ReadFile(s.endpoint.KnownHostsPath)
	if err != nil {
		conn.Close()
		return nil, err
	}
	for len(hostsRaw) > 0 {
		_, _, pinned, _, rest, parseErr := ssh.ParseKnownHosts(hostsRaw)
		if parseErr != nil {
			break
		}
		hostsRaw = rest
		if (verified == nil || pinned.Type() == ssh.KeyAlgoED25519) && hostKeys(s.endpoint.Address, conn.RemoteAddr(), pinned) == nil {
			if pinned.Type() == ssh.KeyAlgoRSA {
				cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			} else {
				cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, pinned.Type())
			}
		}
	}
	if len(cfg.HostKeyAlgorithms) == 0 {
		conn.Close()
		return nil, errors.New("no pinned SSH host key for endpoint")
	}
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	cc, ch, req, err := ssh.NewClientConn(conn, s.endpoint.Address, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if verified != nil {
		if observed == nil {
			conn.Close()
			return nil, errors.New("missing verified host key")
		}
		*verified = managementIdentity{HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(observed))), Signer: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), conn: conn}
	}
	return ssh.NewClient(cc, ch, req), nil
}

const (
	maxHelperReplyBytes    = 12 << 20
	maxListPortsReplyBytes = 64 << 10
)

func (s *SSH) Call(ctx context.Context, request Request) (Reply, error) {
	raw, err := json.Marshal(request)
	if err != nil {
		return Reply{}, err
	}
	command := HelperPath
	if request.Action != "exec" && request.Action != "ready" && request.Action != "list-ports" {
		command = "sudo -n -- " + HelperPath
	}
	limit := maxHelperReplyBytes
	if request.Action == "list-ports" {
		limit = maxListPortsReplyBytes
	}
	if request.Mount != nil && len(request.Mount.PluginSecrets) > 0 {
		// On cancellation the SSH session can still be reading stdin. Close
		// the pipe and join its writer before wiping the serialized request.
		input, output := io.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); defer output.Close(); _, _ = output.Write(raw) }()
		defer func() { _ = input.Close(); <-done; clear(raw) }()
		return s.invokeWithLimit(ctx, command, input, limit)
	}
	return s.invokeWithLimit(ctx, command, bytes.NewReader(raw), limit)
}

func (s *SSH) InstallJuiceFS(ctx context.Context, archive []byte) (Reply, error) {
	if len(archive) == 0 || len(archive) > MaxJuiceFSArchive {
		return Reply{}, errors.New("invalid JuiceFS archive size")
	}
	return s.invokeWithLimit(ctx, "sudo -n -- "+HelperPath+" install-juicefs", bytes.NewReader(archive), maxHelperReplyBytes)
}

func (s *SSH) InstallStoragePlugin(ctx context.Context, driver string, raw []byte) (Reply, error) {
	if !ValidStoragePluginDriver(driver) || len(raw) < 64 || len(raw) > maxStoragePluginBinary {
		return Reply{}, errors.New("invalid storage plugin binary")
	}
	return s.invokeWithLimit(ctx, "sudo -n -- "+HelperPath+" install-storage-plugin "+driver, bytes.NewReader(raw), maxHelperReplyBytes)
}

func (s *SSH) invoke(ctx context.Context, command string, input io.Reader) (Reply, error) {
	return s.invokeWithLimit(ctx, command, input, maxHelperReplyBytes)
}

func (s *SSH) invokeWithLimit(ctx context.Context, command string, input io.Reader, limit int) (Reply, error) {
	var reply Reply
	client, err := s.dial(ctx)
	if err != nil {
		return reply, err
	}
	defer client.Close()
	// Bound channel creation as well as command execution: a stalled guest can
	// withhold NewSession's reply before the select below is reached.
	stopCancel := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopCancel()
	session, err := client.NewSession()
	if err != nil {
		return reply, err
	}
	defer session.Close()
	session.Stdin = input
	out := &limitedBuffer{limit: limit}
	session.Stdout = out
	session.Stderr = io.Discard
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		_ = client.Close()
		return reply, fmt.Errorf("guest outcome unknown: %w", ctx.Err())
	case err = <-done:
	}
	if err != nil {
		return reply, errors.New("guest helper failed; outcome unknown")
	}
	if out.truncated {
		return reply, errors.New("guest helper response too large")
	}
	return decodeHelperReply(out.Bytes())
}

func decodeHelperReply(raw []byte) (Reply, error) {
	var reply Reply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return Reply{}, errors.New("invalid guest helper response")
	}
	if !protocol.ValidStorageErrorCode(reply.ErrorCode) {
		reply.ErrorCode = ""
	}
	return reply, reply.Err()
}

// Err accepts legacy replies without a code. Unknown codes never reach status.
func (r Reply) Err() error {
	if r.Error == "" {
		return nil
	}
	if protocol.ValidStorageErrorCode(r.ErrorCode) {
		return &protocol.StorageDiagnostic{Code: r.ErrorCode, Message: r.Error}
	}
	return errors.New(r.Error)
}

func (s *SSH) Run(ctx context.Context, r protocol.ExecRequest) (protocol.ExecResult, error) {
	unknown := protocol.ExecResult{State: "unknown", ExitCode: -1}
	reply, err := s.Call(ctx, Request{Action: "exec", Exec: &r})
	if err != nil {
		return unknown, err
	}
	if reply.Result == nil {
		return unknown, errors.New("guest returned no execution result")
	}
	return *reply.Result, nil
}
func (s *SSH) Ready(ctx context.Context) (string, error) {
	r, err := s.ReadyInfo(ctx)
	return r.BootID, err
}

func (s *SSH) ReadyInfo(ctx context.Context) (Reply, error) {
	r, err := s.Call(ctx, Request{Action: "ready"})
	if err != nil {
		return Reply{}, err
	}
	if r.BootID == "" {
		return Reply{}, errors.New("guest boot identity missing")
	}
	return r, nil
}
func (s *SSH) ListPorts(ctx context.Context) ([]protocol.ListeningPort, error) {
	r, err := s.Call(ctx, Request{Action: "list-ports"})
	if err != nil {
		return nil, err
	}
	return r.ListeningPorts, nil
}
func (s *SSH) DialGuest(ctx context.Context, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid guest service port")
	}
	client, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	conn, _, err := dialGuestLoopback(ctx, client, port)
	if err != nil {
		client.Close()
		return nil, err
	}
	return &sshConn{Conn: conn, client: client}, nil
}

// dialGuestLoopback dials only the hardcoded guest loopback literals 127.0.0.1
// and (on connection refused) [::1]. It never dials arbitrary hosts or IPs.
// The returned bool reports whether the underlying SSH transport itself failed;
// channel-level rejections (e.g. ConnectionFailed, Prohibited, ResourceShortage)
// leave the shared SSH client intact so healthy sibling streams stay open.
func dialGuestLoopback(ctx context.Context, client *ssh.Client, port int) (net.Conn, bool, error) {
	portStr := strconv.Itoa(port)
	conn, err := client.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", portStr))
	if err == nil {
		return conn, false, nil
	}
	if ctx.Err() != nil {
		return nil, false, err
	}
	if !isGuestPortRefused(err) {
		if isSSHChannelRejection(err) {
			return nil, false, err
		}
		return nil, true, err
	}
	conn, err6 := client.DialContext(ctx, "tcp", net.JoinHostPort("::1", portStr))
	if err6 == nil {
		return conn, false, nil
	}
	if ctx.Err() != nil {
		return nil, false, err6
	}
	if isSSHChannelRejection(err6) {
		return nil, false, err6
	}
	return nil, true, err6
}

func isGuestPortRefused(err error) bool {
	if err == nil {
		return false
	}
	var openErr *ssh.OpenChannelError
	if errors.As(err, &openErr) {
		return openErr.Reason == ssh.ConnectionFailed
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isSSHChannelRejection(err error) bool {
	if err == nil {
		return false
	}
	var openErr *ssh.OpenChannelError
	if errors.As(err, &openErr) {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

type sshConn struct {
	net.Conn
	client *ssh.Client
	once   sync.Once
}

func (c *sshConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { _ = c.client.Close() })
	return err
}
func (c *sshConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}

// ReverseForward binds only the source guest loopback. Each link has its own
// SSH connection; closing it cannot interrupt another link or management session.
// The local target is a private Unix socket, never a host-wide TCP proxy.
type ReverseTunnel interface {
	io.Closer
	Done() <-chan struct{}
	Addr() net.Addr
}

func (s *SSH) ReverseForward(ctx context.Context, guestPort int, socketPath string) (ReverseTunnel, error) {
	if guestPort < 1024 || guestPort > 65535 {
		return nil, errors.New("link guest port must be 1024..65535")
	}
	return s.reverseForward(ctx, guestPort, socketPath)
}

// ReverseForwardEndpoint exposes an administrator-approved Unix socket on
// guest loopback, through the VM's pinned SSH management connection.
func (s *SSH) ReverseForwardEndpoint(ctx context.Context, port int, socketPath string) (ReverseTunnel, error) {
	if port < 0 || port > 65535 {
		return nil, errors.New("invalid endpoint guest port")
	}
	st, err := os.Lstat(socketPath)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("approved Unix socket unavailable")
	}
	return s.reverseForward(ctx, port, socketPath)
}

// ReverseForwardDynamic allocates a private guest loopback port. It is used by
// the fixed storage endpoint transport; the caller reads Addr for its mapping.
func (s *SSH) ReverseForwardDynamic(ctx context.Context, socketPath string) (ReverseTunnel, error) {
	return s.reverseForward(ctx, 0, socketPath)
}

func (s *SSH) reverseForward(ctx context.Context, guestPort int, socketPath string) (ReverseTunnel, error) {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("link requires private Unix socket")
	}
	client, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	type listenResult struct {
		listener net.Listener
		err      error
	}
	listened := make(chan listenResult, 1)
	go func() {
		ln, err := client.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(guestPort)))
		listened <- listenResult{ln, err}
	}()
	var ln net.Listener
	select {
	case <-ctx.Done():
		client.Close()
		result := <-listened
		if result.listener != nil {
			_ = result.listener.Close()
		}
		return nil, ctx.Err()
	case result := <-listened:
		ln, err = result.listener, result.err
	}
	if err != nil {
		client.Close()
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	f := &forward{cancel: cancel, client: client, listener: ln, done: make(chan struct{})}
	go func() { <-child.Done(); _ = f.Close() }()
	go func() {
		defer f.Close()
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer a.Close()
				b, err := (&net.Dialer{}).DialContext(child, "unix", socketPath)
				if err != nil {
					return
				}
				defer b.Close()
				copyBoth(child, a, b)
			}()
		}
	}()
	return f, nil
}

type forward struct {
	cancel   context.CancelFunc
	client   *ssh.Client
	listener net.Listener
	once     sync.Once
	done     chan struct{}
}

func (f *forward) Done() <-chan struct{} { return f.done }
func (f *forward) Addr() net.Addr        { return f.listener.Addr() }

func (f *forward) Close() error {
	f.once.Do(func() { f.cancel(); _ = f.listener.Close(); _ = f.client.Close(); close(f.done) })
	return nil
}
func copyBoth(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
			return
		case <-done:
		}
	}
	_ = a.Close()
	_ = b.Close()
}
