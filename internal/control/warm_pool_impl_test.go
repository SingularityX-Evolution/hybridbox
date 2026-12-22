package control

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestWarmPoolRouteIsolationAndPersistence(t *testing.T) {
	f := newFixture(t, "operator")
	n, device := f.readyNode()
	path := "/v1/nodes/" + n.ID + "/warm-pool"
	bucket := protocol.WarmPoolBucketStatus{WarmPoolBucket: protocol.WarmPoolBucket{Environment: "dev", VCPU: 2, MemoryMiB: 2048, DiskGiB: 1, Target: 2}, Ready: 1, Warming: 1}
	pool := &protocol.WarmPoolStatus{Buckets: []protocol.WarmPoolBucketStatus{bucket}}
	report := protocol.Report{Status: &protocol.NodeStatus{Platform: "darwin", Arch: "arm64", Phase: "notready", Limits: protocol.DefaultNodeLimits(), WarmPool: pool}}
	send := func(want int) {
		t.Helper()
		if code, out := f.request(device, "", "POST", "/v1/nodes/self/reports", "", report); code != want {
			t.Fatal(code, string(out))
		}
	}
	send(200)
	pool.Buckets[0].Ready = 2
	send(400)
	pool.Buckets = []protocol.WarmPoolBucketStatus{bucket, bucket}
	send(400)
	f.http.Close()
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.start()
	for _, token := range []string{f.alice, f.bob} {
		code, data := f.request(f.client, token, "GET", path, "", nil)
		var v protocol.WarmPoolStatus
		if code != 200 || json.Unmarshal(data, &v) != nil || len(v.Buckets) != 1 || v.Buckets[0] != bucket {
			t.Fatal(code, string(data))
		}
	}
	if code, _ := f.request(device, "", "GET", path, "", nil); code != 403 {
		t.Fatal(code)
	}
	for _, tc := range []struct {
		a      actor
		status int
	}{{actor{project: "other", role: "owner"}, 404}, {actor{project: n.Project, role: "viewer"}, 403}} {
		err := f.s.warmPool.HandleWarmPoolRoute(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil), tc.a)
		if e, ok := err.(*apiError); !ok || e.status != tc.status {
			t.Fatal(err)
		}
	}
	code, raw := f.request(f.client, f.alice, "GET", "/v1/nodes", "", nil)
	var directory []protocol.Node
	if code != 200 || json.Unmarshal(raw, &directory) != nil || len(directory) != 1 || directory[0].Status.WarmPool != nil {
		t.Fatal(code, string(raw))
	}
}
