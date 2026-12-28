package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/hosthttp"
	"github.com/tailscale/tailcat"
	"golang.org/x/net/http/httpproxy"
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
		if route := relayRoutes.hosts[req.URL.Host]; route != nil && route.proxy.Host != "" && req.URL.Scheme == "https" {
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
	current := relayRoutes.hosts[n.HostName]
	if current == nil {
		current = &route
		relayRoutes.hosts[n.HostName] = current
	} else if current.auth != route.auth || current.proxy != route.proxy {
		// Two simultaneous ports on the same host must not silently share
		// conflicting NO_PROXY decisions through the host-only hook.
		return errors.New("conflicting proxy routes for the same DERP host")
	}
	current.refs++
	p.hosts = append(p.hosts, n.HostName)
	return nil
}

func prepareRelay(ctx context.Context, ci *tailcat.ConnInfo, mapURL string, server bool) (*relayProxy, error) {
	if httpproxy.FromEnvironment().HTTPSProxy == "" {
		return nil, nil
	}
	regions := ci.Region
	var dm *tailcfg.DERPMap
	if len(regions) == 0 && ci.RegionID != 0 {
		var opts []any
		if server {
			opts = append(opts, tailcat.ExpandForServer)
		}
		if mapURL != "" {
			opts = append(opts, tailcat.DERPMapURL(mapURL))
		}
		var err error
		fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		dm, err = tailcat.FetchDERPMap(fetchCtx, opts...)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("fetch DERP map failed; check HTTPS proxy and relay TLS")
		}
		for _, region := range dm.Regions {
			regions = append(regions, region)
		}
	}
	resolve := hosthttp.ProxyFunc()
	p := &relayProxy{server: server}
	proxied := make(map[*tailcfg.DERPNode]bool)
	for _, r := range regions {
		if r == nil {
			p.close()
			return nil, errors.New("invalid DERP region")
		}
		for _, n := range r.Nodes {
			if n == nil || n.HostName == "" || strings.ContainsAny(n.HostName, "\r\n") {
				p.close()
				return nil, errors.New("invalid DERP host")
			}
			if n.STUNOnly {
				continue
			}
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
			proxied[n] = u != nil
		}
	}
	if dm != nil {
		if err := ci.Expand(ctx, dm); err != nil {
			p.close()
			return nil, err
		}
	}
	// A map can contain both bypassed and proxied regions. Only wait
	// for a tunnel when the selected region requires one on every node.
	count := 0
	for _, r := range ci.Region {
		for _, n := range r.Nodes {
			if n.STUNOnly {
				continue
			}
			if !proxied[n] {
				return p, nil
			}
			count++
		}
	}
	if count > 0 {
		p.single = count == 1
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
		} else {
			return
		}
	case strings.Contains(format, "derp.Recv(") || strings.Contains(format, "derp.Send("):
		if len(args) == 0 || !strings.Contains(fmt.Sprint(args[len(args)-1]), "connect to region") {
			return
		}
		err = errors.New("DERP proxy connection failed; check proxy reachability and TLS")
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
		return errors.New("DERP proxy CONNECT timed out")
	}
}

func (c *Client) relayContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.prepared && httpproxy.FromEnvironment().HTTPSProxy != "" {
		ci, err := tailcat.ParseAddr(c.tail.Server)
		if err != nil {
			return nil, nil, errors.New("invalid transport address")
		}
		embedded := len(ci.Region) != 0
		p, err := prepareRelay(ctx, &ci, c.tail.DERPMapURL, false)
		if err != nil {
			return nil, nil, err
		}
		if !embedded {
			c.tail.Server = ci.Addr()
		}
		c.proxy = p
		c.tail.Logf = p.logf
	}
	c.prepared = true
	p := c.proxy.attempt()
	if p == nil {
		return ctx, func() {}, nil
	}
	sub, cancel := context.WithCancelCause(ctx)
	go func() {
		if err := p.wait(sub); err != nil {
			cancel(err)
		}
	}()
	return sub, func() { cancel(nil) }, nil
}
