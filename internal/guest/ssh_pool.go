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
	pool      *sandboxSSHPool
	key       SSHPoolKey
	client    *ssh.Client
	active    int
	broken    bool
	idleTimer *time.Timer
	idleSeq   uint64
}

type dialWave struct {
	ch      chan struct{}
	waiters int
}

type sandboxSSHPool struct {
	key         SSHPoolKey
	clients     []*pooledSSH
	activeTotal int
	dialing     int
	retrying    int
	wave        *dialWave
	evicted     bool
	dialCtx     context.Context
	dialCancel  context.CancelFunc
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
	var bound *sandboxSSHPool
	retrying := false
	for attempt := 0; attempt < 2; attempt++ {
		entry, sp, reused, err := p.acquire(ctx, key, ep, bound, retrying)
		retrying = false
		if err != nil {
			return nil, err
		}
		bound = sp
		dialCtx, dialCancel := context.WithCancel(ctx)
		stopEvict := context.AfterFunc(sp.dialCtx, dialCancel)
		conn, broken, dialErr := dialGuestLoopback(dialCtx, entry.client, port)
		stopEvict()
		dialCancel()
		if dialErr == nil {
			return &pooledSSHConn{Conn: conn, pool: p, entry: entry}, nil
		}
		if broken {
			wantRetry := reused && ctx.Err() == nil && attempt == 0
			if p.evictEntryForRetry(entry, wantRetry) {
				// Retry once within the SAME bound sandbox pool when a stale
				// idle pooled transport died before this channel opened.
				retrying = true
				continue
			}
			return nil, dialErr
		}
		p.releaseSlot(entry)
		return nil, dialErr
	}
	return nil, errors.New("guest SSH dial exhausted retries")
}

func (p *SSHPool) acquire(ctx context.Context, key SSHPoolKey, ep protocol.GuestEndpoint, bound *sandboxSSHPool, fromRetry bool) (*pooledSSH, *sandboxSSHPool, bool, error) {
	firstIter := true
	for {
		var toClose []*ssh.Client
		p.mu.Lock()
		if firstIter && fromRetry && bound != nil {
			if bound.retrying > 0 {
				bound.retrying--
			}
		}
		firstIter = false
		if err := ctx.Err(); err != nil {
			if bound != nil {
				p.cleanupEmptyPoolLocked(bound)
			}
			p.mu.Unlock()
			return nil, nil, false, err
		}
		if p.closed {
			p.mu.Unlock()
			return nil, nil, false, net.ErrClosed
		}
		if bound == nil {
			sp := p.sandboxes[key.SandboxID]
			if sp != nil && sp.key != key {
				toClose = p.detachSandboxLocked(key.SandboxID)
				sp = nil
			}
			if sp == nil {
				dialCtx, dialCancel := context.WithCancel(context.Background())
				sp = &sandboxSSHPool{key: key, dialCtx: dialCtx, dialCancel: dialCancel}
				p.sandboxes[key.SandboxID] = sp
			}
			bound = sp
		} else if bound.evicted || p.sandboxes[key.SandboxID] != bound {
			p.mu.Unlock()
			return nil, nil, false, errors.New("sandbox SSH pool evicted or rotated")
		}
		sp := bound
		if sp.activeTotal >= p.maxStreams {
			p.cleanupEmptyPoolLocked(sp)
			p.mu.Unlock()
			closeSSHClients(toClose)
			return nil, nil, false, errors.New("sandbox port-forward concurrency limit reached")
		}
		for _, c := range sp.clients {
			if !c.broken && c.active < p.maxChannels {
				if c.idleTimer != nil {
					c.idleTimer.Stop()
					c.idleTimer = nil
					c.idleSeq++
				}
				c.active++
				sp.activeTotal++
				p.mu.Unlock()
				closeSSHClients(toClose)
				return c, sp, true, nil
			}
		}
		// Coalesce concurrent cold dials: each in-flight dial keeps 1 slot for
		// its own caller and exposes (maxChannels - 1) slots for waiters in the
		// current wave.
		pendingForWaiters := sp.dialing * max(0, p.maxChannels-1)
		if sp.wave != nil && sp.wave.waiters < pendingForWaiters {
			w := sp.wave
			w.waiters++
			p.mu.Unlock()
			closeSSHClients(toClose)
			select {
			case <-w.ch:
				p.mu.Lock()
				w.waiters--
				p.mu.Unlock()
				continue
			case <-ctx.Done():
				p.mu.Lock()
				w.waiters--
				p.cleanupEmptyPoolLocked(sp)
				p.mu.Unlock()
				return nil, nil, false, ctx.Err()
			}
		}
		if len(sp.clients)+sp.dialing >= p.maxClients {
			p.cleanupEmptyPoolLocked(sp)
			p.mu.Unlock()
			closeSSHClients(toClose)
			return nil, nil, false, errors.New("sandbox port-forward concurrency limit reached")
		}
		sp.dialing++
		if sp.wave == nil {
			sp.wave = &dialWave{ch: make(chan struct{})}
		}
		poolDialCtx := sp.dialCtx
		p.mu.Unlock()
		closeSSHClients(toClose)

		dialCtx, dialCancel := context.WithCancel(ctx)
		stopEvict := context.AfterFunc(poolDialCtx, dialCancel)
		cli, err := p.dialFunc(dialCtx, ep)
		stopEvict()
		dialCancel()

		p.mu.Lock()
		sp.dialing--
		if sp.wave != nil {
			close(sp.wave.ch)
			if sp.dialing > 0 && !sp.evicted && !p.closed {
				sp.wave = &dialWave{ch: make(chan struct{})}
			} else {
				sp.wave = nil
			}
		}
		if err != nil {
			p.cleanupEmptyPoolLocked(sp)
			p.mu.Unlock()
			return nil, nil, false, err
		}
		closed := p.closed
		evicted := sp.evicted || p.sandboxes[key.SandboxID] != sp
		atLimit := sp.activeTotal >= p.maxStreams
		if closed || evicted || atLimit {
			p.cleanupEmptyPoolLocked(sp)
			p.mu.Unlock()
			_ = cli.Close()
			if closed {
				return nil, nil, false, net.ErrClosed
			}
			if evicted {
				return nil, nil, false, errors.New("sandbox SSH pool evicted or rotated")
			}
			return nil, nil, false, errors.New("sandbox port-forward concurrency limit reached")
		}
		entry := &pooledSSH{
			pool:   sp,
			key:    key,
			client: cli,
			active: 1,
		}
		sp.clients = append(sp.clients, entry)
		sp.activeTotal++
		p.mu.Unlock()
		return entry, sp, false, nil
	}
}

func (p *SSHPool) cleanupEmptyPoolLocked(sp *sandboxSSHPool) {
	if sp == nil || sp.evicted {
		return
	}
	if len(sp.clients) == 0 && sp.dialing == 0 && sp.retrying == 0 && (sp.wave == nil || sp.wave.waiters == 0) && p.sandboxes[sp.key.SandboxID] == sp {
		sp.dialCancel()
		delete(p.sandboxes, sp.key.SandboxID)
	}
}

func (p *SSHPool) releaseSlot(entry *pooledSSH) {
	var closeClient *ssh.Client
	p.mu.Lock()
	sp := entry.pool
	if entry.active > 0 {
		entry.active--
	}
	if sp != nil && sp.activeTotal > 0 {
		sp.activeTotal--
	}
	if entry.broken {
		if entry.active == 0 {
			closeClient = entry.client
		}
	} else if entry.active == 0 && !p.closed && sp != nil && !sp.evicted && p.sandboxes[entry.key.SandboxID] == sp {
		timeout := p.idleTimeout
		if timeout <= 0 {
			timeout = DefaultIdleSSHTimeout
		}
		entry.idleSeq++
		seq := entry.idleSeq
		entry.idleTimer = time.AfterFunc(timeout, func() {
			p.expireIdle(entry, seq)
		})
	}
	p.mu.Unlock()
	if closeClient != nil {
		_ = closeClient.Close()
	}
}

func (p *SSHPool) evictEntryForRetry(entry *pooledSSH, wantRetry bool) bool {
	var closeClient *ssh.Client
	canRetry := false
	p.mu.Lock()
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
		entry.idleTimer = nil
		entry.idleSeq++
	}
	sp := entry.pool
	if sp != nil {
		if entry.active > 0 {
			entry.active--
		}
		if sp.activeTotal > 0 {
			sp.activeTotal--
		}
		for i, c := range sp.clients {
			if c == entry {
				sp.clients = append(sp.clients[:i], sp.clients[i+1:]...)
				break
			}
		}
		if wantRetry && !p.closed && !sp.evicted && p.sandboxes[entry.key.SandboxID] == sp {
			sp.retrying++
			canRetry = true
		} else {
			p.cleanupEmptyPoolLocked(sp)
		}
	} else if entry.active > 0 {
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
	return canRetry
}

func (p *SSHPool) expireIdle(entry *pooledSSH, seq uint64) {
	var closeClient *ssh.Client
	p.mu.Lock()
	if p.closed || entry.broken || entry.active > 0 || entry.idleTimer == nil || entry.idleSeq != seq {
		p.mu.Unlock()
		return
	}
	entry.idleTimer = nil
	entry.broken = true
	sp := entry.pool
	if sp != nil {
		for i, c := range sp.clients {
			if c == entry {
				sp.clients = append(sp.clients[:i], sp.clients[i+1:]...)
				break
			}
		}
		p.cleanupEmptyPoolLocked(sp)
	}
	closeClient = entry.client
	p.mu.Unlock()
	if closeClient != nil {
		_ = closeClient.Close()
	}
}

// EvictSandbox immediately closes and removes all pooled SSH connections for a
// sandbox and cancels any in-flight handshakes (called on stop, delete,
// revocation, or boot change).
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
	sp.evicted = true
	if sp.dialCancel != nil {
		sp.dialCancel()
	}
	if sp.wave != nil {
		close(sp.wave.ch)
		sp.wave = nil
	}
	var toClose []*ssh.Client
	for _, c := range sp.clients {
		if c.idleTimer != nil {
			c.idleTimer.Stop()
			c.idleTimer = nil
			c.idleSeq++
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
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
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
