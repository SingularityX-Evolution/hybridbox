package transport

import (
	"sync"
	"testing"

	"github.com/tailscale/tailcat"
)

// Exercise the real SetPrivateKey/ReSTUN startup path under -race, including
// recovery with the same keys and immediate changes to the fallback set.
func TestMagicsockConcurrentStartupAndRecovery(t *testing.T) {
	disableExternalChecks(t)
	ctx := t.Context()
	relay := func() *LocalRelay {
		t.Helper()
		r, err := NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	home, away := relay(), relay()
	home.Region.RegionID, home.Region.Nodes[0].RegionID = 901, 901
	keys := make([]*tailcat.PrivateKey, 4)
	for i := range keys {
		keys[i] = tailcat.NewPrivateKey()
	}
	for round := range 2 {
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		ready.Add(len(keys))
		for i, k := range keys {
			done.Go(func() {
				region := CloneDERPRegion(home.Region, i%2 == 0)
				ready.Done()
				<-start
				n, ln, _, err := newNodeTransport(ctx, k, region, "")
				if err != nil {
					t.Errorf("round %d node %d: %v", round, i, err)
					return
				}
				defer n.Close()
				defer ln.Close()
				checkHome := func(stage string) {
					if got := n.observedHome(n.Status()); got != int(region.RegionID) {
						t.Errorf("round %d node %d %s: HomeDERP = %d, want %d", round, i, stage, got, region.RegionID)
					}
				}
				checkHome("startup")
				d := &nodeDialer{n: n}
				peer := tailcat.NewPrivateKey()
				p, err := n.addPeer(peer.Private.Public(), nodeDisco(peer.Private).Public(), peer.Public.PresharedKey, away.Region, d)
				if err != nil {
					t.Errorf("round %d node %d add peer: %v", round, i, err)
					return
				}
				n.sys.MagicSock.Get().ReSTUN("test-peer-change")
				checkHome("peer added")
				n.release(p, d)
				checkHome("peer removed")
			})
		}
		ready.Wait()
		close(start)
		done.Wait()
	}
}
