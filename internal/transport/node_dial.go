package transport

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/hosthttp"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// A nodeDialer owns only its streams and a reference to the destination.
// Closing a sandbox must not stop the listener or any other sandbox.
type nodeDialer struct {
	n      *nodeTransport
	life   context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	peer   *nodePeer
	epoch  int64
}

func (d *nodeDialer) close() error {
	d.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.peer != nil {
		d.n.release(d.peer, d)
		d.peer = nil
	}
	return nil
}

func (d *nodeDialer) acquire(ctx context.Context, c *tailcat.Client) (*nodePeer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.life.Err() != nil {
		return nil, net.ErrClosed
	}
	if d.peer != nil {
		return d.peer, nil
	}
	ci, err := tailcat.ParseAddr(c.Server)
	if err != nil || ci.ServerPublic.IsZero() || ci.ServerDiscoPublic.IsZero() || ci.PresharedKey.IsZero() {
		return nil, errors.New("invalid transport destination")
	}
	if len(ci.Region) == 0 && c.DERPMapURL != "" {
		route, e := prepareRelay(ctx, &ci, c.DERPMapURL, false)
		if e != nil {
			return nil, e
		}
		defer route.close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(ci.Region) != 1 || !validRegion(ci.Region[0]) {
		return nil, errors.New("missing or ambiguous destination region")
	}
	d.peer, err = d.n.addPeer(ci.ServerPublic.NodePublic, ci.ServerDiscoPublic.DiscoPublic, ci.PresharedKey, ci.Region[0], d)
	return d.peer, err
}

// Embedded addresses elide region IDs and node names. Match the actual
// relay, retaining the listener's TLS and STUN settings and home region.
func (n *nodeTransport) findRegion(r *tailcfg.DERPRegion) tailcfg.DERPRegionID {
	for id, existing := range n.regions {
		for _, a := range existing.Nodes {
			for _, b := range r.Nodes {
				if !a.STUNOnly && a.HostName == b.HostName && a.DERPPort == b.DERPPort && a.CertName == b.CertName && a.IPv4 == b.IPv4 && a.IPv6 == b.IPv6 && a.InsecureForTests == b.InsecureForTests {
					return id
				}
			}
		}
	}
	return 0
}

func (n *nodeTransport) regionFor(r *tailcfg.DERPRegion) (tailcfg.DERPRegionID, error) {
	if id := n.findRegion(r); id != 0 {
		return id, nil
	}
	route, err := registerRegions([]*tailcfg.DERPRegion{r}, hosthttp.ProxyFunc(), false)
	if err != nil {
		return 0, err
	}
	// Never recycle IDs: late notifications from a retired region must
	// not complete an unrelated connection attempt.
	n.nextRegion++
	if n.nextRegion == n.self.HomeDERP() {
		n.nextRegion++
	}
	id := n.nextRegion
	n.routes.Store(id, route)
	remote := r.Clone()
	remote.RegionID = id
	remote.NoMeasureNoHome = true
	remote.RegionCode = fmt.Sprint(id)
	for i, node := range remote.Nodes {
		node.RegionID = id
		node.Name = fmt.Sprintf("peer-%d-%d", id, i)
	}
	n.regions = maps.Clone(n.regions)
	n.regions[id] = remote
	n.sys.MagicSock.Get().SetDERPMapWithoutReSTUN(&tailcfg.DERPMap{Regions: n.regions})
	return id, nil
}

func (n *nodeTransport) addPeer(k key.NodePublic, dk key.DiscoPublic, psk tailcat.PresharedKey, remote *tailcfg.DERPRegion, d *nodeDialer) (*nodePeer, error) {
	n.update.Lock()
	defer n.update.Unlock()
	if n.life.Err() != nil {
		return nil, net.ErrClosed
	}
	ip := nodeIP(k)
	if k.IsZero() || ip == nodeIP(n.self.Key()) {
		return nil, errors.New("invalid peer")
	}
	p := n.peer(ip)
	// A new authenticated target lease replaces the old session for all
	// sandboxes, even if the advertised key and address did not change.
	if p != nil && p.node.Key() == k && d != nil && p.ready != nil && d.epoch > p.epoch {
		for handle := range p.handles {
			handle.cancel()
		}
		n.removePeer(p)
		p = nil
	}
	if p != nil && remote != nil && p.node.Key() == k && p.ready == nil && p.active == 0 && time.Since(p.lastSeen) >= inboundIdleTTL {
		n.removePeer(p)
		p = nil
	}
	if p != nil {
		// Never replace a live peer's identity, PSK, or direction.
		if p.node.Key() != k || p.node.DiscoKey() != dk || p.psk != psk || (remote != nil) != (p.ready != nil) {
			return nil, errors.New("conflicting transport peer")
		}
		if remote != nil {
			if d.epoch != p.epoch || n.findRegion(remote) != p.node.HomeDERP() {
				return nil, errors.New("conflicting peer lease or region")
			}
			p.handles[d] = struct{}{}
		} else {
			p.lastSeen = time.Now()
		}
		return p, nil
	}
	region := n.self.HomeDERP()
	p = &nodePeer{psk: psk}
	if remote != nil {
		var err error
		region, err = n.regionFor(remote)
		if err != nil {
			return nil, err
		}
		p.ready = make(chan struct{})
		p.epoch = d.epoch
		p.handles = map[*nodeDialer]struct{}{d: {}}
	} else {
		if n.inbound >= maxInboundPeers {
			return nil, errors.New("inbound peer limit reached")
		}
		n.inbound++
		p.lastSeen = time.Now()
	}
	n.nextID++
	p.node = transportNode(n.nextID, k, dk, region)
	n.mu.Lock()
	n.peers[ip] = p
	n.mu.Unlock()
	n.sys.MagicSock.Get().UpsertPeer(p.node)
	return p, nil
}

func (n *nodeTransport) release(p *nodePeer, d *nodeDialer) {
	n.update.Lock()
	defer n.update.Unlock()
	delete(p.handles, d)
	if len(p.handles) == 0 && n.life.Err() == nil && n.peer(nodeIP(p.node.Key())) == p {
		n.removePeer(p)
	}
}

// removePeer runs with update held. Forget WireGuard state before the same
// key can register again. Keep the home region and all shared relay routes.
func (n *nodeTransport) removePeer(p *nodePeer) {
	n.mu.Lock()
	delete(n.peers, nodeIP(p.node.Key()))
	if p.ready == nil {
		n.inbound--
	}
	id := p.node.HomeDERP()
	drop := id != n.self.HomeDERP()
	if drop {
		for _, other := range n.peers {
			if other.node.HomeDERP() == id {
				drop = false
				break
			}
		}
	}
	n.mu.Unlock()
	n.sys.MagicSock.Get().RemovePeer(p.node.ID())
	n.sys.Engine.Get().SyncDevicePeer(p.node.Key())
	if drop {
		n.regions = maps.Clone(n.regions)
		delete(n.regions, id)
		n.sys.MagicSock.Get().SetDERPMapWithoutReSTUN(&tailcfg.DERPMap{Regions: n.regions})
		if route, ok := n.routes.LoadAndDelete(id); ok {
			route.(*relayProxy).close()
		}
	}
}

// up runs only pre-grant operations. A restarted legacy target can retain
// its keys and address but forget our registration. Give a cached path a
// short first attempt, then share one renewed handshake across all handles.
// Never replay the application header or extend the caller's deadline.
func (d *nodeDialer) up(ctx context.Context, c *tailcat.Client, attempt func(context.Context, *nodePeer) error) error {
	if !d.n.enter() {
		return net.ErrClosed
	}
	defer d.n.workers.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.life, cancel)
	defer stop()
	// Map expansion and announcements share the original setup budget.
	setup, finishSetup := context.WithTimeout(ctx, 10*time.Second)
	defer finishSetup()
	defer func() {
		if errors.Is(setup.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			diag.Record(ctx, "setup_10s", time.Time{}, setup.Err(), 0)
		}
	}()
	p, err := d.acquire(setup, c)
	diag.Record(setup, "region_enter", time.Time{}, err, 0)
	if err != nil {
		return err
	}
	d.n.mu.RLock()
	ready := p.ready
	d.n.mu.RUnlock()
	select {
	case <-ready:
		first, finish := context.WithTimeout(setup, 750*time.Millisecond)
		err = attempt(first, p)
		finish()
		if err == nil || setup.Err() != nil || d.life.Err() != nil {
			return err
		}
		ready, err = d.rearm(p, ready)
		if err != nil {
			return err
		}
	default:
	}
	if err := d.announce(setup, p, ready); err != nil {
		return err
	}
	if setup.Err() != nil {
		return setup.Err()
	}
	finishSetup()
	return attempt(ctx, p)
}

// rearm serializes with lease replacement and last-handle close. Only the
// first failed attempt for a given ready channel may invalidate its session.
func (d *nodeDialer) rearm(p *nodePeer, old chan struct{}) (chan struct{}, error) {
	n := d.n
	n.update.Lock()
	defer n.update.Unlock()
	k := p.node.Key()
	ip := nodeIP(k)
	if d.life.Err() != nil || n.peer(ip) != p {
		return nil, net.ErrClosed
	}
	if p.ready != old {
		return p.ready, nil
	}
	n.mu.Lock()
	p.ready = make(chan struct{})
	// A failed preflight on a sibling is not evidence that the target
	// restarted. Keep its live WireGuard session and repeat only the Meow
	// handshake. A verified newer lease still replaces the entire peer in
	// addPeer. A sole legacy handle can recover a same-key restart below.
	if len(p.handles) > 1 {
		n.mu.Unlock()
		return p.ready, nil
	}
	// The previous session may still have sockets whose FIN was lost on
	// restart. Forget only the cached WireGuard session, retaining routes,
	// TCP sockets, peer bindings and handles. A scheduled rekey alone may
	// be throttled until after the caller's deadline.
	p.resetting = true
	n.mu.Unlock()
	n.sys.Engine.Get().SyncDevicePeer(k)
	n.mu.Lock()
	p.resetting = false
	n.mu.Unlock()
	return p.ready, nil
}

func (d *nodeDialer) announce(ctx context.Context, p *nodePeer, ready <-chan struct{}) error {
	pkt := tailcat.EncodeMeowPing(d.n.self.Key(), d.n.self.DiscoKey())
	var proxyReady <-chan struct{}
	var pending *relayAttempt
	var timeout <-chan time.Time
	if entry, ok := d.n.routes.Load(p.node.HomeDERP()); ok {
		if pending = entry.(*relayProxy).attempt(); pending != nil {
			proxyReady = pending.ready
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			timeout = timer.C
		}
	}
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	var count int64
	send := func() {
		diag.Record(ctx, "meow", time.Time{}, nil, count)
		count++
		d.n.sys.MagicSock.Get().SendDERPPacketTo(p.node.Key(), p.node.HomeDERP(), pkt)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	send()
	for {
		select {
		case <-ready:
			diag.Record(ctx, "meow_ack", time.Time{}, nil, count-1)
			d.n.advertise(p.node)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-proxyReady:
			if pending.err != nil {
				return pending.err
			}
			proxyReady, timeout = nil, nil
			continue
		case <-timeout:
			return errors.New("DERP proxy CONNECT timed out")
		case <-retry.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			send()
		}
	}
}

func (d *nodeDialer) dial(ctx context.Context, c *tailcat.Client) (net.Conn, error) {
	var conn net.Conn
	err := d.up(ctx, c, func(ctx context.Context, p *nodePeer) error {
		diag.Mark(ctx, "tcp")
		tcp, err := d.n.stack.DialContextTCP(ctx, netip.AddrPortFrom(nodeIP(p.node.Key()), port))
		if err != nil {
			return err
		}
		conn = tcp
		return nil
	})
	return conn, err
}

func (d *nodeDialer) ping(ctx context.Context, c *tailcat.Client) (*ipnstate.PingResult, error) {
	var res *ipnstate.PingResult
	err := d.up(ctx, c, func(ctx context.Context, p *nodePeer) error {
		var err error
		res, err = d.pingPeer(ctx, p.node)
		return err
	})
	return res, err
}

func (d *nodeDialer) pingPeer(ctx context.Context, dst tailcfg.NodeView) (*ipnstate.PingResult, error) {
	ch := make(chan *ipnstate.PingResult, 1)
	d.n.sys.MagicSock.Get().Ping(dst, new(ipnstate.PingResult), 0, func(r *ipnstate.PingResult) {
		select {
		case ch <- r:
		default:
		}
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.life.Done():
		return nil, net.ErrClosed
	case res := <-ch:
		if res.Err != "" {
			return nil, errors.New(res.Err)
		}
		return res, nil
	}
}
