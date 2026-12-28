package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type versionedGuest struct{ *fakeGuest }

func (v versionedGuest) ReadyInfo(context.Context) (guest.Reply, error) {
	return guest.Reply{BootID: v.boot, Build: component.Build{Version: "v1.2.3", ProtocolMin: 1, ProtocolMax: 1}}, nil
}

func TestComponentAgentNegotiation(t *testing.T) {
	a, _, g, _ := fixture(t)
	d := a.desired
	b := &d.Sandboxes[0]
	b.Observed, b.BootID = "running", g.boot
	digest := strings.Repeat("b", 64)
	state := protocol.RuntimeState{State: "running", BootID: b.BootID, ExpectedHelperSHA256: digest, MeasuredHelperSHA256: digest}
	if boot, err := guestReady(t.Context(), versionedGuest{g}, &state); err != nil || boot != g.boot || state.HelperBuild.Version != "v1.2.3" {
		t.Fatal("missing guest build")
	}
	a.local[b.ID] = observed{State: state, Generation: b.Generation}
	raw, _ := json.Marshal(protocol.Report{Observations: []protocol.Observation{{Runtime: state}}})
	if bytes.Contains(raw, []byte(digest)) || bytes.Contains(raw, []byte("version")) {
		t.Fatal("legacy report body changed")
	}
	a.cfg.Build = component.Build{Version: "v1.4.0"}
	a.digest = func() string { return digest }
	var enabled atomic.Bool
	status := make(chan component.Status, 3)
	unblock := make(chan struct{})
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/self/commands":
			next := d
			next.SupportsComponentStatusV1 = enabled.Load()
			json.NewEncoder(w).Encode(next)
		case "/v1/nodes/self/reports":
			w.WriteHeader(200)
		case "/v1/component-status":
			var v component.Status
			if json.NewDecoder(r.Body).Decode(&v) != nil {
				t.Error("bad snapshot")
			}
			status <- v
			<-unblock
			w.WriteHeader(404)
		default:
			t.Error("unknown endpoint")
		}
	}))
	defer h.Close()
	defer close(unblock)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	a.cfg.Client.URL, a.cfg.Client.CAFile = h.URL, ca
	cc, err := client.New(a.cfg.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	a.control = cc
	if err := a.sync(t.Context()); err != nil || a.componentSnapshot().Role != "" {
		t.Fatal("incorrect legacy negotiation", err)
	}
	enabled.Store(true)
	if err := a.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-status:
		if v.Version != "v1.4.0" || v.ArtifactSHA256 != digest || len(v.GuestHelpers) != 1 || v.GuestHelpers[0].Measured != digest || v.GuestHelpers[0].Version != "v1.2.3" {
			t.Fatalf("incomplete agent snapshot: %+v", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing optional status")
	}
	enabled.Store(false)
	if err := a.sync(t.Context()); err != nil || a.componentSnapshot().Role != "" {
		t.Fatal("heartbeat blocked or rollback ignored", err)
	}
}
