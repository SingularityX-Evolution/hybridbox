package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func TestTerminalNDJSONInputPreservesControlBytes(t *testing.T) {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	for _, m := range []protocol.TerminalMessage{{Type: "input", Data: []byte("ls\r\x03\x1b[A")}, {Type: "resize", Cols: 100, Rows: 30}, {Type: "close"}} {
		_ = encoder.Encode(m)
	}
	var got []protocol.TerminalMessage
	if err := sendTerminalInput(&b, func(m protocol.TerminalMessage) error { got = append(got, m); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || string(got[0].Data) != "ls\r\x03\x1b[A" || got[1].Cols != 100 {
		t.Fatalf("%+v", got)
	}
}

func TestTerminalInputFailureNeverReplaysBytes(t *testing.T) {
	input := strings.NewReader("{\"type\":\"input\",\"data\":\"YQ==\"}\n{\"type\":\"input\",\"data\":\"Yg==\"}\n")
	want := errors.New("connection outcome unknown")
	calls := 0
	err := sendTerminalInput(input, func(protocol.TerminalMessage) error { calls++; return want })
	if !errors.Is(err, want) || calls != 1 {
		t.Fatalf("input replayed after failure: calls=%d error=%v", calls, err)
	}
}

func TestTerminalRenewalRetainsIDAndPeerAndClassifiesDenial(t *testing.T) {
	for _, status := range []int{200, 401, 403, 404, 409, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var body map[string]string
				if r.Method != "POST" || r.URL.Path != "/v1/connections/grant-original/renew" || r.Header.Get("Authorization") != "Bearer current-user" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["source_peer_key"] != "original-peer" {
					t.Error("renewal changed grant, actor or peer")
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(protocol.SignedGrant{Payload: "renewed", Signature: "signature"})
			}))
			defer server.Close()
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := client.New(client.Config{URL: server.URL, CAFile: ca, Token: "current-user"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			g, err := renewTerminalGrant(context.Background(), c, protocol.Grant{ID: "grant-original", SourcePeerKey: "original-peer"})
			permanent := status == 401 || status == 403 || status == 404 || status == 409
			if calls != 1 || errors.Is(err, transport.ErrTerminalAuthorizationDenied) != permanent || status == 200 && (err != nil || g.Payload != "renewed") || status != 200 && err == nil {
				t.Fatalf("bad renewal behavior: calls=%d grant=%+v error=%v", calls, g, err)
			}
		})
	}
}

func TestTerminalInitialGrantBindsSandboxPeerAndLifetime(t *testing.T) {
	now := time.Now()
	grant := protocol.Grant{ID: "grant-test", Actor: "alice", Project: "project", SourcePeerKey: "peer", TargetNodeID: "node-test", TargetSandboxID: "sbx-test", TargetGeneration: 1, Action: "exec", PolicyRevision: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	for _, change := range []func(*protocol.Grant){nil,
		func(g *protocol.Grant) { g.TargetSandboxID = "sbx-other" },
		func(g *protocol.Grant) { g.SourcePeerKey = "other-peer" },
		func(g *protocol.Grant) { g.Project = "other-project" },
		func(g *protocol.Grant) { g.IssuedAt = now.Add(5*time.Second + time.Millisecond) },
		func(g *protocol.Grant) { g.ExpiresAt = now.Add(6 * time.Minute) },
		func(g *protocol.Grant) { g.ExpiresAt = now.Add(-time.Second) },
		func(g *protocol.Grant) { g.SourceNodeID = "node-source" },
	} {
		g := grant
		if change != nil {
			change(&g)
		}
		raw, _ := json.Marshal(g)
		signed := protocol.SignedGrant{Payload: base64.RawURLEncoding.EncodeToString(raw), Signature: strings.Repeat("s", 86)}
		_, err := initialTerminalGrant(signed, "sbx-test", "peer", "project", now)
		if (err != nil) != (change != nil) {
			t.Fatalf("unexpected grant result: %+v %v", g, err)
		}
	}
}

func TestTerminalRejectsMalformedOrUnboundedInput(t *testing.T) {
	for _, text := range []string{"not JSON\n", "{\"type\":\"output\"}\n", strings.Repeat("x", 129<<10)} {
		called := false
		if err := sendTerminalInput(strings.NewReader(text), func(protocol.TerminalMessage) error { called = true; return nil }); err == nil || called {
			t.Fatal("invalid input forwarded")
		}
	}
	var output bytes.Buffer
	if err := run(context.Background(), []string{"terminal", "sbx-test", "--cols", "0"}, strings.NewReader(""), &output, &output); err == nil {
		t.Fatal("invalid dimensions accepted before login")
	}
}
