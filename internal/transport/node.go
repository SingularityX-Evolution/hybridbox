// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Adapted from github.com/tailscale/tailcat v0.7.0 (see LICENSE.tailcat).
// tailcat.Server has no dial API, and tailcat.Client starts a second
// magicsock. DERP has only one active destination per node key. Use the
// public Tailscale engine APIs for a single, TCP-only tailcat endpoint.
package transport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/device"
	go4mem "go4.org/mem"
	"go4.org/netipx"
	"tailscale.com/disco"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/router"
	"tailscale.com/wgengine/wgcfg"
)

type nodeTransport struct {
	sys     *tsd.System
	stack   *netstack.Impl
	self    tailcfg.NodeView
	disco   key.DiscoPrivate
	psk     tailcat.PresharedKey
	address string
	life    context.Context
	cancel  context.CancelFunc

	// Serialize peer updates separately from the lookups made by WireGuard.
	update    sync.Mutex
	nextID    tailcfg.NodeID
	regions   map[tailcfg.DERPRegionID]*tailcfg.DERPRegion
	mu        sync.RWMutex
	peers     map[netip.Addr]*nodePeer
	endpoints []netip.AddrPort
}

type nodePeer struct {
	node tailcfg.NodeView
	psk  tailcat.PresharedKey
	// Inbound peers use our listener PSK. Outbound peers use the destination
	// PSK and may never initiate connections to our listener.
	ready   chan struct{} // outbound only, closed on authenticated DERP ack
	epoch   int64
	handles map[*nodeDialer]struct{} // guarded by update
}

func nodeIP(k key.NodePublic) netip.Addr {
	a := tsaddr.TailscaleULARange().Addr().As16()
	raw := k.Raw32()
	copy(a[6:], raw[:10])
	return netip.AddrFrom16(a)
}

// Match tailcat.DiscoPublicForNode. The node key itself is never used
// as a discovery key or advertised in direct-path discovery packets.
func nodeDisco(k key.NodePrivate) key.DiscoPrivate {
	raw := k.Raw32()
	mac := hmac.New(sha256.New, raw[:])
	mac.Write([]byte("github.com/tailscale/tailcat disco key v1"))
	b := mac.Sum(nil)
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	return key.DiscoPrivateFromRaw32(go4mem.B(b))
}

func transportNode(id tailcfg.NodeID, pub key.NodePublic, dk key.DiscoPublic, region tailcfg.DERPRegionID) tailcfg.NodeView {
	ips := []netip.Prefix{netip.PrefixFrom(nodeIP(pub), 128)}
	// magicsock.Ping falls back to Hostinfo when Name is empty. Tailcat
	// peers have no host metadata, so use a synthetic name as upstream does.
	return (&tailcfg.Node{
		ID: id, StableID: tailcfg.StableNodeID(fmt.Sprint(id)), Name: fmt.Sprintf("peer%d.tailcat.", id),
		User: 100, Key: pub, DiscoKey: dk, HomeDERP: region, Addresses: ips, AllowedIPs: ips,
	}).View()
}

func newNodeTransport(ctx context.Context, k *tailcat.PrivateKey, region *tailcfg.DERPRegion, mapURL string) (*nodeTransport, net.Listener, error) {
	if region == nil {
		ci := tailcat.ConnInfo{RegionID: -1}
		if err := ci.Expand(ctx, tailcat.ExpandForServer, tailcat.DERPMapURL(mapURL)); err != nil {
			return nil, nil, err
		}
		region = ci.Region[0]
	}
	if region.RegionID <= 0 {
		return nil, nil, errors.New("missing relay region ID")
	}
	pub := k.Private.Public()
	dk := nodeDisco(k.Private)
	ci := tailcat.ConnInfo{ServerPublic: tailcat.NodePublic{NodePublic: pub}, ServerDiscoPublic: tailcat.DiscoPublic{DiscoPublic: dk.Public()}, PresharedKey: k.Public.PresharedKey, Region: []*tailcfg.DERPRegion{region}}
	n := &nodeTransport{
		sys: tsd.NewSystem(), self: transportNode(1, pub, dk.Public(), region.RegionID),
		disco: dk, psk: ci.PresharedKey, address: string(ci.Addr()),
		nextID: 1, peers: make(map[netip.Addr]*nodePeer),
		regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{region.RegionID: region},
	}
	n.life, n.cancel = context.WithCancel(context.Background())
	ln, err := n.start(k.Private)
	if err != nil {
		n.Close()
		return nil, nil, err
	}
	return n, ln, nil
}

func (n *nodeTransport) start(priv key.NodePrivate) (net.Listener, error) {
	sys := n.sys
	bus := sys.Bus.Get()
	mon, err := netmon.New(bus, logger.Discard)
	if err != nil {
		return nil, err
	}
	sys.Set(mon)
	dialer := &tsdial.Dialer{Logf: logger.Discard}
	sys.Set(dialer)
	sys.Set(new(mem.Store))
	netns.SetEnabled(false) // same userspace networking mode as tailcat
	eng, err := wgengine.NewUserspaceEngine(logger.Discard, wgengine.Config{
		NetMon: mon, Dialer: dialer, SetSubsystem: sys.Set, Metrics: sys.UserMetricsRegistry(), HealthTracker: sys.HealthTracker.Get(), EventBus: bus,
		OnDERPRecv: n.receive, DERPAppName: "tailcat-server", ForceDiscoKey: n.disco,
	})
	if err != nil {
		return nil, err
	}
	sys.Set(eng)
	sys.NetstackRouter.Set(true)
	mc := sys.MagicSock.Get()
	ns, err := netstack.Create(logger.Discard, sys.Tun.Get(), eng, mc, dialer, sys.DNSManager.Get(), sys.ProxyMapper())
	if err != nil {
		return nil, err
	}
	n.stack = ns
	sys.Set(ns)
	ns.ProcessLocalIPs = true
	// Only the bound in-stack socket can accept TCP. Never forward to the host.
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) { return nil, true }
	sys.Tun.Get().Start()
	local := n.self.Addresses().At(0)
	var nets netipx.IPSetBuilder
	nets.AddPrefix(local)
	allowed, _ := nets.IPSet()
	eng.SetFilter(filter.New([]filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}), Srcs: []netip.Prefix{tsaddr.TailscaleULARange()},
		Dsts: []filter.NetPortRange{{Net: local, Ports: filter.PortRange{First: port, Last: port}}},
	}}, nil, allowed, nil, nil, logger.Discard))
	if err := ns.Start(nil); err != nil {
		return nil, err
	}
	mc.SetPrivateKey(priv)
	mc.SetDERPMap(&tailcfg.DERPMap{Regions: n.regions})
	mc.SetNetworkMap(n.self, nil)
	eng.SetSelfNode(n.self)
	ns.UpdateNetstackIPs(&netmap.NetworkMap{NodeKey: n.self.Key(), SelfNode: n.self})
	mc.SetNetworkUp(true)
	eng.SetPeerConfigFunc(n.peerConfig)
	eng.SetPeerByIPPacketFunc(func(dst netip.Addr) (key.NodePublic, bool) {
		p := n.peer(dst)
		if p == nil {
			return key.NodePublic{}, false
		}
		return p.node.Key(), true
	})
	eng.SetStatusCallback(n.onStatus)
	ips := []netip.Prefix{local}
	if err := eng.Reconfig(&wgcfg.Config{PrivateKey: priv, Addresses: ips}, &router.Config{LocalAddrs: ips}, &dns.Config{}); err != nil {
		return nil, err
	}
	mon.Start()
	return ns.ListenTCP("tcp6", netip.AddrPortFrom(local.Addr(), port).String())
}

func (n *nodeTransport) Close() error {
	n.update.Lock()
	n.cancel()
	n.update.Unlock()
	if n.stack != nil {
		n.stack.Close()
	}
	if eng, ok := n.sys.Engine.GetOK(); ok {
		eng.Close()
	}
	if mon, ok := n.sys.NetMon.GetOK(); ok {
		mon.Close()
	}
	if d, ok := n.sys.Dialer.GetOK(); ok {
		d.Close()
	}
	n.sys.Bus.Get().Close()
	return nil
}

func (n *nodeTransport) Status() *ipnstate.Status {
	sb := ipnstate.StatusBuilder{WantPeers: true}
	n.sys.MagicSock.Get().UpdateStatus(&sb)
	n.sys.Engine.Get().UpdateStatus(&sb)
	return sb.Status()
}

func (n *nodeTransport) peer(ip netip.Addr) *nodePeer {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.peers[ip]
}

func (n *nodeTransport) peerConfig(k key.NodePublic) (wgcfg.PeerConfig, bool) {
	p := n.peer(nodeIP(k))
	if p == nil || p.node.Key() != k {
		return wgcfg.PeerConfig{}, false
	}
	return wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{p.node.Addresses().At(0)}, PresharedKey: device.NoisePresharedKey(p.psk)}, true
}

func (n *nodeTransport) inboundKey(addr net.Addr) string {
	if a, ok := addr.(*net.TCPAddr); ok {
		if p := n.peer(a.AddrPort().Addr()); p != nil && p.ready == nil {
			return p.node.Key().String()
		}
	}
	return ""
}

func (n *nodeTransport) receive(region tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool {
	if !tailcat.IsMeowPacket(pkt) {
		return false
	}
	if tailcat.IsMeowedPacket(pkt) {
		if p := n.peer(nodeIP(src)); p != nil && p.node.Key() == src && p.ready != nil && p.node.HomeDERP() == region {
			n.mu.Lock()
			select {
			case <-p.ready:
			default:
				close(p.ready)
			}
			n.mu.Unlock()
		}
	} else if claimed, dk, ok := tailcat.ParseMeowPing(pkt); ok && claimed == src && region == n.self.HomeDERP() {
		// Do not re-enter magicsock from its read callback.
		go func() {
			if p, err := n.addPeer(src, dk, n.psk, nil, nil); err == nil {
				n.sys.MagicSock.Get().SendDERPPacketTo(src, region, tailcat.EncodeMeowed())
				n.advertise(p.node)
			}
		}()
	}
	return true
}

func (n *nodeTransport) onStatus(st *wgengine.Status, err error) {
	if st == nil || err != nil {
		return
	}
	var eps []netip.AddrPort
	for _, ep := range st.LocalAddrs {
		eps = append(eps, ep.Addr)
	}
	slices.SortFunc(eps, netip.AddrPort.Compare)
	eps = slices.Compact(eps)
	n.mu.Lock()
	defer n.mu.Unlock()
	if slices.Equal(eps, n.endpoints) {
		return
	}
	n.endpoints = eps
	for _, p := range n.peers {
		go n.advertise(p.node)
	}
}

func (n *nodeTransport) advertise(peer tailcfg.NodeView) {
	n.mu.RLock()
	eps := n.endpoints
	n.mu.RUnlock()
	if len(eps) == 0 || n.life.Err() != nil {
		return
	}
	payload := (&disco.CallMeMaybe{MyNumber: eps}).AppendMarshal(nil)
	pkt := n.self.DiscoKey().AppendTo([]byte(disco.Magic))
	pkt = append(pkt, n.disco.Shared(peer.DiscoKey()).Seal(payload)...)
	n.sys.MagicSock.Get().SendDERPPacketTo(peer.Key(), peer.HomeDERP(), pkt)
}
