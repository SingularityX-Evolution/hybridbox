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
		if err := ci.Expand(ctx, tailcat.DERPMapURL(c.DERPMapURL)); err != nil {
			return nil, err
		}
	}
	if len(ci.Region) != 1 || len(ci.Region[0].Nodes) == 0 {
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

func (n *nodeTransport) regionFor(r *tailcfg.DERPRegion) tailcfg.DERPRegionID {
	if id := n.findRegion(r); id != 0 {
		return id
	}
	id := tailcfg.DERPRegionID(1)
	for n.regions[id] != nil {
		id++
	}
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
	n.sys.MagicSock.Get().SetDERPMap(&tailcfg.DERPMap{Regions: n.regions})
	return id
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
	// A new authenticated creator lease replaces the old session for all
	// sandboxes, even if the advertised key and address did not change.
	if p != nil && p.node.Key() == k && d != nil && p.epoch > 0 && d.epoch > p.epoch {
		for handle := range p.handles {
			handle.cancel()
		}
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
		}
		return p, nil
	}
	region := n.self.HomeDERP()
	p = &nodePeer{psk: psk}
	if remote != nil {
		region = n.regionFor(remote)
		p.ready = make(chan struct{})
		p.epoch = d.epoch
		p.handles = map[*nodeDialer]struct{}{d: {}}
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
		n.sys.MagicSock.Get().SetDERPMap(&tailcfg.DERPMap{Regions: n.regions})
	}
}

// As in tailcat.Client.Ping, retry only the idempotent peer announcement,
// never a grant or an operation. The caller's shorter deadline still wins.
func (d *nodeDialer) up(ctx context.Context, c *tailcat.Client) (tailcfg.NodeView, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := d.acquire(ctx, c)
	if err != nil {
		return tailcfg.NodeView{}, err
	}
	select {
	case <-p.ready:
		return p.node, nil
	default:
	}
	pkt := tailcat.EncodeMeowPing(d.n.self.Key(), d.n.self.DiscoKey())
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	for {
		d.n.sys.MagicSock.Get().SendDERPPacketTo(p.node.Key(), p.node.HomeDERP(), pkt)
		select {
		case <-p.ready:
			go d.n.advertise(p.node)
			return p.node, nil
		case <-d.life.Done():
			return tailcfg.NodeView{}, net.ErrClosed
		case <-ctx.Done():
			return tailcfg.NodeView{}, ctx.Err()
		case <-retry.C:
		}
	}
}

func (d *nodeDialer) dial(ctx context.Context, c *tailcat.Client) (net.Conn, error) {
	dst, err := d.up(ctx, c)
	if err != nil {
		return nil, err
	}
	return d.n.stack.DialContextTCP(ctx, netip.AddrPortFrom(nodeIP(dst.Key()), port))
}

func (d *nodeDialer) ping(ctx context.Context, c *tailcat.Client) (*ipnstate.PingResult, error) {
	dst, err := d.up(ctx, c)
	if err != nil {
		return nil, err
	}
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
