package control

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type wanListener struct {
	net.Listener
	spike atomic.Bool
}
type wanConn struct {
	net.Conn
	link *wanListener
}

func (l *wanListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &wanConn{c, l}, nil
}
func (c *wanConn) Write(b []byte) (int, error) {
	delay := 200 * time.Millisecond
	if c.link.spike.CompareAndSwap(true, false) {
		delay = 1950 * time.Millisecond
	}
	time.Sleep(delay)
	return c.Conn.Write(b)
}

func TestCreatorWANSession(t *testing.T) {
	isolateEgressRelay()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	f := newFixture(t, "operator")
	loopback := net.JoinHostPort(f.http.Listener.Addr().(*net.TCPAddr).IP.String(), "0")
	relay, err := transport.NewLocalRelay(ctx, loopback, loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var restarts, posts, lookups atomic.Int32
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/egress/nodes" && r.Method == "GET" {
			// A drained replacement must survive both a transient directory
			// failure and the old child's delayed FIN before its first receipt.
			switch lookups.Add(1) {
			case 1:
				w.WriteHeader(503)
				return
			case 2:
				write(w, 200, egress.Directory{CreatorSession: true, GrantPublicKey: f.s.publicKey(), Nodes: []egress.NodeStatus{{
					NodeID: "creator", Role: protocol.NodeRoleEgressOnly,
					Status: protocol.EgressTunnelStatus{State: "connected", Mode: protocol.EgressModeCreator},
				}}})
				return
			}
		}
		if r.URL.Path == "/v1/egress/nodes" && r.Method == "POST" {
			posts.Add(1)
		}
		if r.URL.Path == protocol.CreatorSessionPath {
			switch restarts.Add(1) {
			case 2:
				w.WriteHeader(503)
				return
			case 3:
				w.WriteHeader(401)
				return
			}
		}
		f.s.Handler().ServeHTTP(w, r)
	}))
	link := &wanListener{Listener: api.Listener}
	api.Listener = link
	api.TLS, err = f.s.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	api.EnableHTTP2 = true
	api.StartTLS()
	defer api.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca")
	if err = client.WritePrivateFile(ca, f.s.caPEM); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(client.Config{URL: api.URL, CAFile: ca, Token: f.alice})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	type beat struct {
		id string
		at time.Time
	}
	beats := make(chan beat, 16)
	d := egress.Daemon{Supervised: true, Control: c, Region: relay.Region, NodeID: "creator", KeyPath: filepath.Join(dir, "key"), Accepted: func(id string) {
		select {
		case beats <- beat{id, time.Now()}:
		case <-ctx.Done():
		}
	}}
	d.StartDrain()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	next := func() beat {
		t.Helper()
		select {
		case id := <-beats:
			return id
		case err := <-done:
			t.Fatalf("daemon exited: %v", err)
		case <-ctx.Done():
			t.Fatal("no session acknowledgement")
		}
		return beat{}
	}
	first := next().id
	if lookups.Load() != 3 || !d.DrainStats().Draining {
		t.Fatal("candidate did not wait for handoff while drained")
	}
	d.CancelDrain()
	current := func() *creatorSession {
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		return f.s.creators[d.NodeID]
	}
	old := current()
	if old == nil || old.instance != first {
		t.Fatal("registration missing")
	}
	link.spike.Store(true)
	start := time.Now()
	for time.Since(start) < 3500*time.Millisecond {
		status, raw := f.request(f.client, f.alice, "GET", "/v1/egress/nodes", "", nil)
		nodes := decode[egress.Directory](t, status, raw, 200).Nodes
		if len(nodes) != 1 || nodes[0].Status.State != "connected" || current() != old {
			t.Fatal("session lost during latency spike")
		}
		time.Sleep(100 * time.Millisecond)
	}
	ack := next()
	if ack.id != first || link.spike.Load() || posts.Load() != 0 {
		t.Fatal("session did not survive spike without polling")
	}
	if next().id != first || current() != old {
		t.Fatal("probe after delayed ACK lost the session")
	}
	f.s.mu.Lock()
	gap := old.seen.Sub(ack.at)
	f.s.mu.Unlock()
	if gap < protocol.CreatorKeepalive {
		t.Fatalf("next probe arrived only %v after delayed ACK", gap)
	}
	t.Logf("probe after delayed ACK: %v", gap)
	old.cancel()
	for next().id == first {
	}
	fresh := current()
	if restarts.Load() != 4 || fresh == nil || fresh.epoch <= old.epoch || fresh.instance == old.instance {
		t.Fatal("missing recovery after control restart")
	}
	// A delayed teardown must not publish revocations for the replacement.
	f.s.disconnectCreator(d.NodeID, old)
	if current() != fresh || next().id != fresh.instance {
		t.Fatal("old EOF closed replacement")
	}
	status, raw := f.request(f.client, f.alice, "POST", "/v1/egress/revoke", "", map[string]string{"node_id": d.NodeID})
	decode[map[string]bool](t, status, raw, 200)
	if !fresh.closed.Load() {
		t.Fatal("node revocation did not cancel the stream")
	}
	select {
	case err := <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("revoked daemon did not fail closed")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("daemon continued after revocation")
	}
}

func TestCreatorEOFClosesAdmissionBeforeLock(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &creatorSession{instance: "active", epoch: 1, seen: time.Now(), cancel: cancel}
	n := protocol.Node{ID: "creator", Role: protocol.NodeRoleEgressOnly, ComputeQuota: new(int), Address: "address", PeerKey: "peer"}
	l := daemonLease{Streaming: true, InstanceID: c.instance, Epoch: c.epoch}
	s := &Server{creators: map[string]*creatorSession{n.ID: c}}
	h := creatorPolicy{s}
	if !h.live(n, l) {
		t.Fatal("missing initial admission")
	}
	s.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.disconnectCreator(n.ID, c)
	}()
	select {
	case <-ctx.Done():
		if h.live(n, l) {
			t.Error("closed stream still admitting grants")
		}
	case <-time.After(time.Second):
		t.Error("disconnect queued before fencing admission")
	}
	// Simulate replacement by an earlier waiter before cleanup takes the lock.
	delete(s.creators, n.ID)
	s.mu.Unlock()
	<-done
}

func TestCreatorGrantExpiry(t *testing.T) {
	var c creatorSession
	now := time.Now()
	c.trackGrant(protocol.Grant{ID: "old", IssuedAt: now.Add(-time.Minute), ExpiresAt: now})
	c.trackGrant(protocol.Grant{ID: "live", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if len(c.grants) != 1 || !c.grants["live"].After(now) {
		t.Fatal("expired grant retained or live grant lost")
	}
}

func TestCreatorDisconnectReadsOnlyTrackedGrants(t *testing.T) {
	s := newFixture(t, "operator").s
	n := protocol.Node{ID: "creator", Address: "active"}
	lease := daemonLease{InstanceID: "daemon", Epoch: 2, Streaming: true}
	c := &creatorSession{instance: lease.InstanceID, epoch: lease.Epoch, cancel: func() {}}
	now := s.now().UTC()
	g := protocol.Grant{ID: "active", Action: "egress", TargetNodeID: n.ID, TargetLeaseEpoch: c.epoch, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	c.trackGrant(g)
	s.creators = map[string]*creatorSession{n.ID: c}
	for _, row := range []struct {
		kind, id string
		data     any
	}{
		{"node", n.ID, n},
		{"egress-session", n.ID, lease},
		{"grant", g.ID, g},
		// A full scan would try to decode this unrelated record and abort.
		{"grant", "unrelated", "opaque"},
	} {
		if err := put(s.store.db, row.kind, row.id, row.data); err != nil {
			t.Fatal(err)
		}
	}
	s.disconnectCreator(n.ID, c)
	if id, err := get[string](s.store.db, "revoked-grant", g.ID); err != nil || id != g.ID {
		t.Fatal("unrelated grant history blocked revocation")
	}
}

// Exercise the production supervisor, TLS listener, client and daemon together.
// The plain handler used by the WAN fixture has no supervisor request deadline.
func TestCreatorSessionLifetime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit time.Duration
		acks  int
	}{
		{"short", 350 * time.Millisecond, 2},
		{"production", 30 * time.Second, 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateEgressRelay()
			f := newFixture(t, "operator")
			cfg := f.cfg
			cfg.StateDir = t.TempDir()
			s, err := NewSupervisor(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			g := s.current.(*Server)
			api := s.HTTPServer(s.TLSConfig())
			if api.ReadTimeout != s.opts.requestTimeout || api.ReadTimeout != 30*time.Second {
				t.Fatal("unexpected production timeouts")
			}
			if tc.name == "short" {
				api.ReadHeaderTimeout, api.ReadTimeout = tc.limit, tc.limit
				api.WriteTimeout, api.IdleTimeout = tc.limit, tc.limit
				s.opts.requestTimeout = tc.limit
			}
			loopback := net.JoinHostPort(f.http.Listener.Addr().(*net.TCPAddr).IP.String(), "0")
			ln, err := net.Listen("tcp", loopback)
			if err != nil {
				t.Fatal(err)
			}
			go api.ServeTLS(ln, "", "")
			defer api.Close()
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca")
			if err := client.WritePrivateFile(ca, g.caPEM); err != nil {
				t.Fatal(err)
			}
			c, err := client.New(client.Config{URL: "https://" + ln.Addr().String(), CAFile: ca, Token: f.alice})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(tc.acks)*protocol.CreatorKeepalive+10*time.Second)
			relay, err := transport.NewLocalRelay(ctx, loopback, loopback)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			defer relay.Close()
			type beat struct {
				epoch string
				at    time.Time
			}
			beats := make(chan beat, tc.acks+1)
			c.OnRegistration = func(_ *url.URL, _ any, epoch string) {
				select {
				case beats <- beat{epoch, time.Now()}:
				case <-ctx.Done():
				}
			}
			d := egress.Daemon{Control: c, Region: relay.Region, NodeID: "creator", KeyPath: filepath.Join(dir, "key")}
			done := make(chan error, 1)
			go func() { done <- d.Run(ctx) }()
			defer cancel()
			var first *creatorSession
			var start time.Time
			var elapsed time.Duration
			for i := 0; i <= tc.acks; i++ {
				select {
				case b := <-beats:
					g.mu.Lock()
					cur := g.creators[d.NodeID]
					g.mu.Unlock()
					if i == 0 {
						first, start = cur, b.at
					}
					elapsed = b.at.Sub(start)
					if b.epoch != "1" || cur == nil || cur != first || first.closed.Load() {
						t.Fatalf("lost first session after %v at acknowledgement %d (epoch %s)", elapsed, i, b.epoch)
					}
				case err := <-done:
					t.Fatalf("daemon exited: %v", err)
				case <-ctx.Done():
					t.Fatal("missing acknowledgement")
				}
			}
			if elapsed < time.Duration(tc.acks)*2*time.Second {
				t.Fatal("session did not span the full keepalive interval")
			}
			t.Logf("epoch 1, %d ACKs, no disconnects in %v", tc.acks, elapsed)
			// A healthy, unbounded stream must not pin a retiring writer.
			retired := make(chan error, 1)
			go func() { retired <- s.Close() }()
			select {
			case err := <-retired:
				if err != nil || !first.closed.Load() {
					t.Fatalf("session not retired cleanly: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("supervisor blocked on live session")
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
