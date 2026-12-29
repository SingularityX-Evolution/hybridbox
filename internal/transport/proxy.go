package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/hosthttp"
	"github.com/tailscale/tailcat"
	"tailscale.com/feature"
	"tailscale.com/tailcfg"
)

// Tailcat uses derphttp.NewRegionClient, which does not use http.Transport
// or SetURLDialer. Its optional proxy hook receives just the TLS host, with
// the port stripped. Resolve NO_PROXY against the real endpoint before
// handing the region to Tailcat. Scope the hook to live relay hosts only.
type relayRoute struct {
	proxy url.URL // sanitized: derphttp may include this URL in errors
	auth  string
	refs  int
}

var relayRoutes = struct {
	sync.Mutex
	hosts map[string]*relayRoute
}{hosts: make(map[string]*relayRoute)}

func init() {
	feature.HookProxyFromEnvironment.Set(func(req *http.Request) (*url.URL, error) {
		relayRoutes.Lock()
		defer relayRoutes.Unlock()
		if route := relayRoutes.hosts[hosthttp.CanonicalHost(req.URL.Host)]; route != nil && route.proxy.Host != "" && req.URL.Scheme == "https" {
			return &route.proxy, nil
		}
		return nil, nil
	})
	feature.HookProxyGetAuthHeader.Set(func(proxy *url.URL) (string, error) {
		relayRoutes.Lock()
		defer relayRoutes.Unlock()
		for _, route := range relayRoutes.hosts {
			if &route.proxy == proxy {
				return route.auth, nil
			}
		}
		return "", nil
	})
}

type relayProxy struct {
	hosts          []string
	server, single bool
	mu             sync.Mutex
	pending        *relayAttempt
}

type relayAttempt struct {
	ready chan struct{}
	err   error
}

func (p *relayProxy) close() {
	if p == nil {
		return
	}
	relayRoutes.Lock()
	defer relayRoutes.Unlock()
	for _, host := range p.hosts {
		route := relayRoutes.hosts[host]
		route.refs--
		if route.refs == 0 {
			delete(relayRoutes.hosts, host)
		}
	}
	p.hosts = nil
}

func (p *relayProxy) register(n *tailcfg.DERPNode, proxy *url.URL) error {
	var route relayRoute
	if proxy != nil {
		route.proxy = url.URL{Scheme: proxy.Scheme, Host: proxy.Host}
		route.auth = hosthttp.ProxyAuthorization(proxy)
	}
	relayRoutes.Lock()
	defer relayRoutes.Unlock()
	host := hosthttp.CanonicalHost(n.HostName)
	current := relayRoutes.hosts[host]
	if current == nil {
		current = &route
		relayRoutes.hosts[host] = current
	} else if current.auth != route.auth || current.proxy != route.proxy {
		// Two simultaneous ports on the same host must not silently share
		// conflicting NO_PROXY decisions through the host-only hook.
		return errors.New("conflicting proxy routes for the same DERP host")
	}
	current.refs++
	p.hosts = append(p.hosts, host)
	return nil
}

// ErrRelayUnavailable intentionally excludes the map URL and proxy details.
var ErrRelayUnavailable = errors.New("relay temporarily unavailable")

func transientMap(err error) bool {
	var n net.Error
	if errors.As(err, &n) && n.Timeout() || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	// Tailcat exposes HTTP failures only as a formatted status.
	for _, code := range []int{502, 503, 504} {
		if strings.HasSuffix(err.Error(), fmt.Sprintf(": %d %s", code, http.StatusText(code))) {
			return true
		}
	}
	return false
}

func prepareRelay(ctx context.Context, ci *tailcat.ConnInfo, mapURL string, server bool) (*relayProxy, error) {
	resolve := hosthttp.ProxyFunc()
	if len(ci.Region) == 0 && ci.RegionID != 0 {
		if mapURL == "" {
			mapURL = tailcat.DefaultDERPMapURL
		}
		// Tailcat fetches maps via http.DefaultClient, which can silently
		// ignore an invalid environment proxy. Reject it before the fetch.
		target, err := url.Parse(mapURL)
		if err != nil {
			return nil, errors.New("invalid DERP map URL")
		}
		if _, err := resolve(target); err != nil {
			return nil, err
		}
		opts := []any{tailcat.DERPMapURL(mapURL)}
		if server {
			opts = append(opts, tailcat.ExpandForServer)
		}
		var dm *tailcfg.DERPMap
		for attempt := 0; attempt < 2; attempt++ {
			fetchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			start := time.Now()
			dm, err = tailcat.FetchDERPMap(fetchCtx, opts...)
			diag.Record(ctx, "map_fetch", start, err, 0)
			cancel()
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !transientMap(err) {
				return nil, errors.New("fetch DERP map failed; check HTTPS proxy and relay TLS")
			}
			if attempt == 1 {
				return nil, ErrRelayUnavailable
			}
		}
		if dm == nil || len(dm.Regions) == 0 {
			return nil, errors.New("empty relay map")
		}
		for id, r := range dm.Regions {
			if !validRegion(r) || r.RegionID != id {
				return nil, errors.New("invalid relay map region")
			}
		}
		if ci.RegionID == -1 {
			// Auto-selection probes every candidate. Retain those routes
			// until the winner has acquired its own references below.
			var candidates []*tailcfg.DERPRegion
			for _, region := range dm.Regions {
				candidates = append(candidates, region)
			}
			probeProxy, err := registerRegions(candidates, resolve, server)
			if err != nil {
				return nil, err
			}
			defer probeProxy.close()
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			ctx = probeCtx
		}
		if err := ci.Expand(ctx, dm); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	for _, r := range ci.Region {
		if !validRegion(r) {
			return nil, errors.New("invalid selected relay region")
		}
	}
	return registerRegions(ci.Region, resolve, server)
}

func registerRegions(regions []*tailcfg.DERPRegion, resolve func(*url.URL) (*url.URL, error), server bool) (*relayProxy, error) {
	// derphttp writes CONNECT authorities directly. Validate the entire
	// selection before building URLs or publishing any host to the hook.
	var nodes []*tailcfg.DERPNode
	for _, r := range regions {
		if r == nil {
			return nil, errors.New("invalid DERP region")
		}
		for _, n := range r.Nodes {
			if n == nil {
				return nil, errors.New("invalid DERP node")
			}
			if n.STUNOnly {
				continue
			}
			if n.DERPPort < 0 || n.DERPPort > 65535 {
				return nil, errors.New("invalid DERP port")
			}
			host := strings.TrimSuffix(n.HostName, ".")
			if !validPublicSTUNHost(host) || (host != n.HostName && net.ParseIP(host) != nil) {
				return nil, errors.New("invalid DERP host")
			}
			nodes = append(nodes, n)
		}
	}
	p := &relayProxy{server: server}
	allProxied := len(nodes) > 0
	for _, n := range nodes {
		port := n.DERPPort
		if port == 0 {
			port = 443
		}
		target := &url.URL{Scheme: "https", Host: net.JoinHostPort(n.HostName, strconv.Itoa(port))}
		u, err := resolve(target)
		if err == nil && u != nil && n.InsecureForTests {
			err = errors.New("refusing unverified TLS for proxied DERP")
		}
		if err == nil {
			err = p.register(n, u)
		}
		if err != nil {
			p.close()
			return nil, err
		}
		allProxied = allProxied && u != nil
	}
	if allProxied {
		p.single = len(nodes) == 1
		p.pending = &relayAttempt{ready: make(chan struct{})}
	}
	return p, nil
}

// Tailcat v0.7.0 retries the initial DERP ping for ten seconds, hiding
// CONNECT errors. Its per-instance Logf is the only exposed notification.
// Recognize only the connection events from the pinned derphttp/magicsock
// versions. Never forward log arguments (which can contain keys or arbitrary
// proxy responses). Do not fail a region on one node's refusal before the
// other nodes have had their turn.
func (p *relayProxy) logf(format string, args ...any) {
	if p == nil {
		return
	}
	var err error
	switch {
	case format == "derphttp: CONNECT dial to %s: %v" && len(args) == 2:
		status, ok := args[1].(string)
		if !ok {
			return
		}
		code, _, _ := strings.Cut(status, " ")
		if code == "200" {
			// Node admission can depend on subsequent control registration.
			// Clients can wait for ServerInfo, servers only for CONNECT.
			if !p.server {
				return
			}
		} else if p.single {
			n, e := strconv.Atoi(code)
			if e != nil || n < 100 || n > 999 {
				return
			}
			err = fmt.Errorf("DERP proxy CONNECT rejected (HTTP %d)", n)
			if n == 502 || n == 503 || n == 504 {
				err = fmt.Errorf("%w: %w", ErrRelayUnavailable, err)
			}
		} else {
			return
		}
	case strings.Contains(format, "derp.Recv(") || strings.Contains(format, "derp.Send("):
		if len(args) == 0 || !strings.Contains(fmt.Sprint(args[len(args)-1]), "connect to region") {
			return
		}
		err = fmt.Errorf("%w: DERP proxy connection failed; check proxy reachability and TLS", ErrRelayUnavailable)
	case strings.Contains(format, "magicsock: derp-%d connected"):
	default:
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending != nil {
		p.pending.err = err
		close(p.pending.ready)
		p.pending = nil
		if err != nil {
			// A transient failure must not poison future opens.
			p.pending = &relayAttempt{ready: make(chan struct{})}
		}
	}
}

func (p *relayProxy) attempt() *relayAttempt {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pending
}

func (p *relayAttempt) wait(ctx context.Context) error {
	if p == nil {
		return nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-p.ready:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("%w: DERP proxy CONNECT timed out", ErrRelayUnavailable)
	}
}

func (c *Client) relayContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	c.mu.Lock()
	// Serialize the first map lookup without holding mu across network
	// operations. Close can interrupt it, and waiting callers can time out.
	for !c.closed && c.preparing != nil {
		ready := c.preparing
		c.mu.Unlock()
		select {
		case <-ready:
		case <-c.closeCh:
			return nil, nil, net.ErrClosed
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, net.ErrClosed
	}
	c.dials.Add(1)
	sub, cancel := context.WithCancelCause(ctx)
	stop := sync.OnceFunc(func() {
		cancel(nil)
		c.dials.Done()
	})
	go func() {
		select {
		case <-c.closeCh:
			cancel(net.ErrClosed)
		case <-sub.Done():
		}
	}()
	if !c.prepared {
		ci, err := tailcat.ParseAddr(c.tail.Server)
		if err != nil {
			stop()
			return nil, nil, errors.New("invalid transport address")
		}
		embedded := len(ci.Region) != 0
		mapURL := c.tail.DERPMapURL
		c.preparing = make(chan struct{})
		c.mu.Unlock()
		p, err := prepareRelay(sub, &ci, mapURL, false)
		c.mu.Lock()
		close(c.preparing)
		c.preparing = nil
		if c.closed {
			p.close()
			err = net.ErrClosed
		}
		if err != nil {
			stop()
			return nil, nil, err
		}
		if !embedded {
			c.tail.Server = ci.Addr()
		}
		c.proxy = p
		c.tail.Logf = p.logf
		c.prepared = true
	}
	if p := c.proxy.attempt(); p != nil {
		go func() {
			if err := p.wait(sub); err != nil {
				cancel(err)
			}
		}()
	}
	return sub, stop, nil
}

func (c *Client) finishDial(ctx context.Context, stop context.CancelFunc, conn net.Conn, err error) error {
	defer stop()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		if conn != nil {
			conn.Close()
		}
		return net.ErrClosed
	}
	if err != nil && context.Cause(ctx) != nil {
		return context.Cause(ctx)
	}
	return err
}

// The engine logs CONNECT with an authority but no region. Only the home
// listener may start on that event, before the node has registered. Remote
// clients wait for the region-specific ServerInfo or authenticated Meowed.
// Never hold the peer update lock inside an engine callback.
func (n *nodeTransport) relayLog(format string, args ...any) {
	var id tailcfg.DERPRegionID
	switch {
	case format == "derphttp: CONNECT dial to %s: %v" && len(args) == 2:
		target, ok := args[0].(string)
		if !ok || !n.homeTargets[target] {
			return
		}
		id = n.self.HomeDERP()
	case strings.Contains(format, "magicsock: derp-%d connected") && len(args) >= 1:
		id, _ = args[0].(tailcfg.DERPRegionID)
	case strings.Contains(format, "derp.Recv(derp-%d)") && len(args) >= 3:
		id, _ = args[1].(tailcfg.DERPRegionID)
	default:
		return
	}
	if route, ok := n.routes.Load(id); ok {
		if strings.Contains(format, "connected") {
			diag.Mark(n.life, "derp_ready")
		} else if strings.Contains(format, "CONNECT") {
			diag.Mark(n.life, "derp_connect")
		}
		route.(*relayProxy).logf(format, args...)
	}
}
