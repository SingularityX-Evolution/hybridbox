package guest

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
)

const (
	DefaultMaxChannelsPerSSH         = 8
	DefaultMaxSSHPerSandbox          = 6
	DefaultMaxTotalStreamsPerSandbox = 48
	DefaultIdleSSHTimeout            = 60 * time.Second
)

// SSHPoolKey isolates pooled SSH connections by sandbox, guest boot, and
// transport endpoint identity so a rebooted or re-addressed VM never shares
// stale connections.
type SSHPoolKey struct {
	SandboxID      string
	BootID         string
	Address        string
	User           string
	PrivateKeyPath string
	KnownHostsPath string
}

type pooledSSH struct {
	key       SSHPoolKey
	client    *ssh.Client
	active    int
	broken    bool
	idleTimer *time.Timer
}

type sandboxSSHPool struct {
	key         SSHPoolKey
	clients     []*pooledSSH
	activeTotal int
	dialing     int
	waiters     int
	dialDone    chan struct{}
}

// SSHPool multiplexes direct-tcpip guest port-forward channels across a bounded
// pool of pinned SSH connections per sandbox.
type SSHPool struct {
	mu          sync.Mutex
	sandboxes   map[string]*sandboxSSHPool
	closed      bool
	maxChannels int
	maxClients  int
	maxStreams  int
	idleTimeout time.Duration
	dialFunc    func(context.Context, protocol.GuestEndpoint) (*ssh.Client, error)
}

// NewSSHPool creates a multiplexed SSH connection pool with production defaults
// (8 channels/SSH, 6 SSH/sandbox, 48 total streams/sandbox, 60s idle expiry).
func NewSSHPool() *SSHPool {
	return &SSHPool{
		sandboxes:   map[string]*sandboxSSHPool{},
		maxChannels: DefaultMaxChannelsPerSSH,
		maxClients:  DefaultMaxSSHPerSandbox,
		maxStreams:  DefaultMaxTotalStreamsPerSandbox,
		idleTimeout: DefaultIdleSSHTimeout,
		dialFunc: func(ctx context.Context, ep protocol.GuestEndpoint) (*ssh.Client, error) {
			return NewSSH(ep).dial(ctx)
		},
	}
}

func poolKey(sandboxID, bootID string, ep protocol.GuestEndpoint) SSHPoolKey {
	return SSHPoolKey{
		SandboxID:      sandboxID,
		BootID:         bootID,
		Address:        ep.Address,
		User:           ep.User,
		PrivateKeyPath: ep.PrivateKeyPath,
		KnownHostsPath: ep.KnownHostsPath,
	}
}

// DialGuest dials guest loopback 127.0.0.1:<port> (falling back to [::1]:<port>
// on connection refused) over a pooled, host-key-pinned SSH connection.
func (p *SSHPool) DialGuest(ctx context.Context, sandboxID, bootID string, ep protocol.GuestEndpoint, port int) (net.Conn, error) {
	if sandboxID == "" || ep.Address == "" || port < 1 || port > 65535 {
		return nil, errors.New("invalid guest dial parameters")
	}
	key := poolKey(sandboxID, bootID, ep)
	for attempt := 0; attempt < 2; attempt++ {
		entry, reused, err := p.acquire(ctx, key, ep)
		if err != nil {
			return nil, err
		}
		conn, broken, dialErr := dialGuestLoopback(ctx, entry.client, port)
		if dialErr == nil {
			return &pooledSSHConn{Conn: conn, pool: p, entry: entry}, nil
		}
		if broken {
			p.evictEntry(entry, true)
			if reused && ctx.Err() == nil && attempt == 0 {
				// Retry once on a fresh SSH connection when an idle pooled
				// transport died before this channel opened.
				continue
			}
			return nil, dialErr
		}
		p.releaseSlot(entry)
		return nil, dialErr
	}
	return nil, errors.New("guest SSH dial exhausted retries")
}

func (p *SSHPool) acquire(ctx context.Context, key SSHPoolKey, ep protocol.GuestEndpoint) (*pooledSSH, bool, error) {
	for {
		var toClose []*ssh.Client
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		sp := p.sandboxes[key.SandboxID]
		if sp != nil && sp.key != key {
			toClose = p.detachSandboxLocked(key.SandboxID)
			sp = nil
		}
		if sp == nil {
			sp = &sandboxSSHPool{key: key}
			p.sandboxes[key.SandboxID] = sp
		}
		if sp.activeTotal >= p.maxStreams {
			p.mu.Unlock()
			closeSSHClients(toClose)
			return nil, false, errors.New("sandbox port-forward concurrency limit reached")
		}
		for _, c := range sp.clients {
			if !c.broken && c.active < p.maxChannels {
				if c.idleTimer != nil {
					c.idleTimer.Stop()
					c.idleTimer = nil
				}
				c.active++
				sp.activeTotal++
				p.mu.Unlock()
				closeSSHClients(toClose)
				return c, true, nil
			}
		}
		// Coalesce concurrent cold dials: each in-flight dial will keep 1 slot
		// for its own caller and expose (maxChannels - 1) slots for waiters.
		pendingForWaiters := sp.dialing * max(0, p.maxChannels-1)
		if sp.waiters < pendingForWaiters && sp.dialDone != nil {
			waitCh := sp.dialDone
			sp.waiters++
			p.mu.Unlock()
			closeSSHClients(toClose)
			select {
			case <-waitCh:
				p.mu.Lock()
				sp.waiters--
				p.mu.Unlock()
				continue
			case <-ctx.Done():
				p.mu.Lock()
				sp.waiters--
				p.mu.Unlock()
				return nil, false, ctx.Err()
			}
		}
		if len(sp.clients)+sp.dialing >= p.maxClients {
			p.mu.Unlock()
			closeSSHClients(toClose)
			return nil, false, errors.New("sandbox port-forward concurrency limit reached")
		}
		sp.dialing++
		if sp.dialDone == nil {
			sp.dialDone = make(chan struct{})
		}
		p.mu.Unlock()
		closeSSHClients(toClose)

		cli, err := p.dialFunc(ctx, ep)

		p.mu.Lock()
		sp.dialing--
		if sp.dialDone != nil {
			close(sp.dialDone)
			sp.dialDone = nil
		}
		if err != nil {
			if len(sp.clients) == 0 && sp.dialing == 0 && sp.waiters == 0 && p.sandboxes[key.SandboxID] == sp {
				delete(p.sandboxes, key.SandboxID)
			}
			p.mu.Unlock()
			return nil, false, err
		}
		// Ensure pool was not closed and sandbox key did not rotate while dialing.
		cur := p.sandboxes[key.SandboxID]
		if p.closed || cur != sp || sp.key != key || sp.activeTotal >= p.maxStreams {
			p.mu.Unlock()
			_ = cli.Close()
			if p.closed {
				return nil, false, net.ErrClosed
			}
			if cur == sp && sp.activeTotal >= p.maxStreams {
				return nil, false, errors.New("sandbox port-forward concurrency limit reached")
			}
			continue
		}
		entry := &pooledSSH{
			key:    key,
			client: cli,
			active: 1,
		}
		sp.clients = append(sp.clients, entry)
		sp.activeTotal++
		p.mu.Unlock()
		return entry, false, nil
	}
}

func (p *SSHPool) releaseSlot(entry *pooledSSH) {
	var closeClient *ssh.Client
	p.mu.Lock()
	sp := p.sandboxes[entry.key.SandboxID]
	if entry.active > 0 {
		entry.active--
	}
	if sp != nil && sp.key == entry.key && sp.activeTotal > 0 {
		sp.activeTotal--
	}
	if entry.broken {
		if entry.active == 0 {
			closeClient = entry.client
		}
	} else if entry.active == 0 && !p.closed && sp != nil && sp.key == entry.key {
		timeout := p.idleTimeout
		if timeout <= 0 {
			timeout = DefaultIdleSSHTimeout
		}
		entry.idleTimer = time.AfterFunc(timeout, func() {
			p.expireIdle(entry)
		})
	}
	p.mu.Unlock()
	if closeClient != nil {
		_ = closeClient.Close()
	}
}

func (p *SSHPool) evictEntry(entry *pooledSSH, releaseCallerSlot bool) {
	var closeClient *ssh.Client
	p.mu.Lock()
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
		entry.idleTimer = nil
	}
	sp := p.sandboxes[entry.key.SandboxID]
	if sp != nil && sp.key == entry.key {
		if releaseCallerSlot {
			if entry.active > 0 {
				entry.active--
			}
			if sp.activeTotal > 0 {
				sp.activeTotal--
			}
		}
		for i, c := range sp.clients {
			if c == entry {
				sp.clients = append(sp.clients[:i], sp.clients[i+1:]...)
				break
			}
		}
		if len(sp.clients) == 0 && sp.dialing == 0 && sp.waiters == 0 {
			delete(p.sandboxes, entry.key.SandboxID)
		}
	} else if releaseCallerSlot && entry.active > 0 {
		entry.active--
	}
	if !entry.broken {
		entry.broken = true
		closeClient = entry.client
	}
	p.mu.Unlock()
	if closeClient != nil {
		_ = closeClient.Close()
	}
}

func (p *SSHPool) expireIdle(entry *pooledSSH) {
	var closeClient *ssh.Client
	p.mu.Lock()
	if p.closed || entry.broken || entry.active > 0 || entry.idleTimer == nil {
		p.mu.Unlock()
		return
	}
	entry.idleTimer = nil
	entry.broken = true
	if sp := p.sandboxes[entry.key.SandboxID]; sp != nil && sp.key == entry.key {
		for i, c := range sp.clients {
			if c == entry {
				sp.clients = append(sp.clients[:i], sp.clients[i+1:]...)
				break
			}
		}
		if len(sp.clients) == 0 && sp.dialing == 0 && sp.waiters == 0 {
			delete(p.sandboxes, entry.key.SandboxID)
		}
	}
	closeClient = entry.client
	p.mu.Unlock()
	if closeClient != nil {
		_ = closeClient.Close()
	}
}

// EvictSandbox immediately closes and removes all pooled SSH connections for a
// sandbox (called on stop, delete, revocation, or boot change).
func (p *SSHPool) EvictSandbox(sandboxID string) {
	if p == nil || sandboxID == "" {
		return
	}
	p.mu.Lock()
	toClose := p.detachSandboxLocked(sandboxID)
	p.mu.Unlock()
	closeSSHClients(toClose)
}

// EvictAll immediately closes and removes all pooled SSH connections across
// every sandbox without permanently closing the pool.
func (p *SSHPool) EvictAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	var toClose []*ssh.Client
	for id := range p.sandboxes {
		toClose = append(toClose, p.detachSandboxLocked(id)...)
	}
	p.mu.Unlock()
	closeSSHClients(toClose)
}

// Close shuts down the pool and closes every pooled SSH connection and idle timer.
func (p *SSHPool) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	var toClose []*ssh.Client
	for id := range p.sandboxes {
		toClose = append(toClose, p.detachSandboxLocked(id)...)
	}
	p.mu.Unlock()
	closeSSHClients(toClose)
	return nil
}

func (p *SSHPool) detachSandboxLocked(sandboxID string) []*ssh.Client {
	sp, ok := p.sandboxes[sandboxID]
	if !ok {
		return nil
	}
	delete(p.sandboxes, sandboxID)
	if sp.dialDone != nil {
		close(sp.dialDone)
		sp.dialDone = nil
	}
	var toClose []*ssh.Client
	for _, c := range sp.clients {
		if c.idleTimer != nil {
			c.idleTimer.Stop()
			c.idleTimer = nil
		}
		if !c.broken {
			c.broken = true
			toClose = append(toClose, c.client)
		}
	}
	sp.clients = nil
	return toClose
}

func closeSSHClients(clients []*ssh.Client) {
	for _, c := range clients {
		if c != nil {
			_ = c.Close()
		}
	}
}

type pooledSSHConn struct {
	net.Conn
	pool  *SSHPool
	entry *pooledSSH
	once  sync.Once
}

func (c *pooledSSHConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.pool.releaseSlot(c.entry)
	})
	return err
}

func (c *pooledSSHConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}
