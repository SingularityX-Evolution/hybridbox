package control

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestLocalProviderReorderedHTTPPolls(t *testing.T) {
	baseTime := time.Now().UTC().Truncate(time.Millisecond)
	oldArrived, releaseOld := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(releaseOld) }) }
	defer release()
	var reads atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		op := ProviderOperation{ID: "op_order", MachineID: "m_order", Type: "create", State: "running", UpdatedAt: baseTime}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/machines":
			write(w, http.StatusAccepted, op)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_order":
			machine := remoteMachine("m_order")
			op.Machine = &machine
			switch reads.Add(1) {
			case 1:
				close(oldArrived)
				select {
				case <-releaseOld:
				case <-r.Context().Done():
					return
				}
				op.UpdatedAt = baseTime.Add(time.Second)
				machine.State = "stopped"
			case 2:
				op.UpdatedAt = baseTime.Add(2 * time.Second)
			case 3:
				op.UpdatedAt = baseTime.Add(3 * time.Second)
				op.State = "succeeded"
			default:
				t.Error("unexpected extra provider poll")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			write(w, http.StatusOK, op)
		default:
			t.Errorf("unexpected loopback provider request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	created := remoteCreate(t, f, f.bob, "reorder-http", "reorder-http-create")
	if created.State != "running" {
		t.Fatalf("provider did not create running operation: %s", created.State)
	}
	type response struct {
		status int
		body   []byte
	}
	delayed := make(chan response, 1)
	path := "/v1/remote/operations/" + created.ID
	go func() {
		status, body := f.request(f.client, f.bob, http.MethodGet, path, "", nil)
		delayed <- response{status, body}
	}()
	select {
	case <-oldArrived:
	case <-time.After(5 * time.Second):
		t.Fatal("old HTTP poll did not enter the provider")
	}
	status, body := f.request(f.client, f.bob, http.MethodGet, path, "", nil)
	fresh := decode[protocol.RemoteOperation](t, status, body, http.StatusOK)
	release()
	select {
	case old := <-delayed:
		reply := decode[protocol.RemoteOperation](t, old.status, old.body, http.StatusOK)
		if reply.State != fresh.State || reply.ID != fresh.ID || reply.UpdatedAt != fresh.UpdatedAt {
			t.Fatalf("old HTTP reply regressed the newer operation: %+v vs %+v", reply, fresh)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delayed client response did not complete")
	}
	status, body = f.request(f.client, f.bob, http.MethodGet, "/v1/remote/sandboxes", "", nil)
	catalog := decode[[]protocol.RemoteSandbox](t, status, body, http.StatusOK)
	if len(catalog) != 1 || catalog[0].ID != created.SandboxID || catalog[0].State != "running" || !catalog[0].Ready {
		t.Fatalf("out-of-order replies overwrote current machine state: %+v", catalog)
	}
	status, body = f.request(f.client, f.bob, http.MethodGet, path, "", nil)
	final := decode[protocol.RemoteOperation](t, status, body, http.StatusOK)
	if final.State != "succeeded" || reads.Load() != 3 {
		t.Fatalf("final completion=%s, provider polls=%d", final.State, reads.Load())
	}
	t.Log("three real HTTP polls against the loopback fixture: newer running reply first, older stopped reply ignored, terminal completion accepted")
}
