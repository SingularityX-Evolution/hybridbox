package client

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestListenerProofRequiresExplicitNonDispatch(t *testing.T) {
	for _, tc := range []struct {
		payload, action string
		ok              bool
	}{
		{`{"code":"transient_not_ready","dispatched":false}`, "exec", true},
		{`{"code":"transient_not_ready","dispatched":true}`, "exec", false},
		{`{"code":"transient_not_ready"}`, "exec", false},
		{`{"code":"transient_not_ready","dispatched":null}`, "exec", false},
		{`{"code":"lease_conflict","dispatched":false}`, "exec", false},
		{`{"code":"transient_not_ready","dispatched":false}`, "connect", false},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(409); fmt.Fprint(w, tc.payload) }))
		c, err := New(Config{URL: srv.URL, CAFile: caFile(t, srv)})
		if err != nil {
			t.Fatal(err)
		}
		err = c.Do(t.Context(), "POST", "/v1/connections", protocol.ConnectionRequest{Action: tc.action}, nil, "")
		c.Close()
		srv.Close()
		if err == nil || (err == ErrListenerPending) != tc.ok {
			t.Fatal("unproven pre-dispatch state")
		}
	}
}
