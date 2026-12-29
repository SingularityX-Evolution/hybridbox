package control

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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
		delay = time.Second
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
	var restarts, posts atomic.Int32
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/egress/nodes" && r.Method == "POST" {
			posts.Add(1)
		}
		if r.URL.Path == protocol.CreatorSessionPath && restarts.Add(1) == 2 {
			w.WriteHeader(503)
			return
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
	beats := make(chan string, 16)
	d := egress.Daemon{Control: c, Region: relay.Region, NodeID: "creator", KeyPath: filepath.Join(dir, "key"), Accepted: func(id string) {
		select {
		case beats <- id:
		case <-ctx.Done():
		}
	}}
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	next := func() string {
		t.Helper()
		select {
		case id := <-beats:
			return id
		case err := <-done:
			t.Fatalf("daemon exited: %v", err)
		case <-ctx.Done():
			t.Fatal("no session acknowledgement")
		}
		return ""
	}
	first := next()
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
	if next() != first || link.spike.Load() || posts.Load() != 0 {
		t.Fatal("session did not survive spike without polling")
	}
	old.cancel()
	for next() == first {
	}
	fresh := current()
	if restarts.Load() != 3 || fresh == nil || fresh.epoch <= old.epoch || fresh.instance == old.instance {
		t.Fatal("missing recovery after control restart")
	}
	// A delayed teardown must not publish revocations for the replacement.
	f.s.disconnectCreator(d.NodeID, old)
	if current() != fresh || next() != fresh.instance {
		t.Fatal("old EOF closed replacement")
	}
	status, raw := f.request(f.client, f.alice, "POST", "/v1/egress/revoke", "", map[string]string{"node_id": d.NodeID})
	decode[map[string]bool](t, status, raw, 200)
	select {
	case err := <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("revoked daemon did not fail closed")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("daemon continued after revocation")
	}
}
