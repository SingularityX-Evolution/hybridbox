package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCreatorOutlivesHTTPTimeout(t *testing.T) {
	const limit = 350 * time.Millisecond
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			kind, b, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), kind, b) != nil {
				return
			}
		}
	}))
	api.Config.ReadTimeout, api.Config.WriteTimeout = limit, limit
	api.StartTLS()
	defer api.Close()
	c, err := New(Config{URL: api.URL, CAFile: caFile(t, api), Token: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.http.Timeout = limit
	dial, cancel := context.WithTimeout(t.Context(), limit)
	ws, err := c.OpenCreator(dial)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	ctx, stop := context.WithTimeout(t.Context(), 10*limit)
	defer stop()
	for range 6 {
		time.Sleep(limit)
		if err := ws.Write(ctx, websocket.MessageBinary, nil); err != nil {
			t.Fatal(err)
		}
		if kind, b, err := ws.Read(ctx); err != nil || kind != websocket.MessageBinary || len(b) != 0 {
			t.Fatalf("invalid acknowledgement: %v", err)
		}
	}
}
