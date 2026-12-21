package control

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestRemoteRejectedReplayPreservesUnknownCreate(t *testing.T) {
	var calls atomic.Int32
	keys := make(chan string, 4)
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		keys <- r.Header.Get("Idempotency-Key")
		switch calls.Add(1) {
		case 1:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
		case 3:
			w.WriteHeader(http.StatusForbidden)
		default:
			write(w, 202, ProviderOperation{ID: "op_recovered", MachineID: "m_recovered", Type: "create", State: "succeeded"})
		}
	})
	op := remoteCreate(t, f, f.bob, "uncertain", "uncertain-key")
	if op.State != "unknown" {
		t.Fatalf("lost response state = %q, want unknown", op.State)
	}
	for range 2 {
		f.restart()
		retry := remoteCreate(t, f, f.bob, "uncertain", "uncertain-key")
		if retry.ID != op.ID || retry.State != "unknown" {
			t.Fatalf("rejected replay discarded uncertain intent: %+v", retry)
		}
		status, body := f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes", "replacement-key",
			protocol.RemoteCreateRequest{Name: "uncertain", TemplateID: "agent-browser"})
		decode[protocol.APIError](t, status, body, 409)
	}
	f.restart()
	recovered := remoteCreate(t, f, f.bob, "uncertain", "uncertain-key")
	if recovered.ID != op.ID || recovered.State != "succeeded" || calls.Load() != 4 {
		t.Fatalf("same-key recovery failed: %+v, calls=%d", recovered, calls.Load())
	}
	for range 4 {
		if key := <-keys; key != op.ID {
			t.Fatalf("upstream replay changed key: %q, want %q", key, op.ID)
		}
	}
}

func TestRemoteRejectedReplayPreservesPendingCreateAfterRestart(t *testing.T) {
	var calls atomic.Int32
	f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	})
	op := remoteCreate(t, f, f.bob, "pending", "pending-key")
	if op.State != "unknown" {
		t.Fatalf("uncertain response state = %q", op.State)
	}
	// Reproduce a crash after the request was sent but before its result was
	// committed: only the original pending intent survives on disk.
	f.s.mu.Lock()
	j, err := get[remoteJournal](f.s.store.db, "remote-operation", op.ID)
	if err == nil {
		j.State, j.Error = "pending", ""
		err = f.s.tx(func(tx *storeTx) error { return put(tx, "remote-operation", j.ID, j) })
	}
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.restart()
	retry := remoteCreate(t, f, f.bob, "pending", "pending-key")
	if retry.ID != op.ID || retry.State != "unknown" {
		t.Fatalf("rejected replay discarded pending intent: %+v", retry)
	}
	status, body := f.request(f.client, f.bob, "POST", "/v1/remote/sandboxes", "pending-new-key",
		protocol.RemoteCreateRequest{Name: "pending", TemplateID: "agent-browser"})
	decode[protocol.APIError](t, status, body, 409)
	if calls.Load() != 2 {
		t.Fatalf("duplicate create dispatched: calls=%d", calls.Load())
	}
}

func TestRemoteFirstRejectedCreateReleasesName(t *testing.T) {
	for _, rejection := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(rejection), func(t *testing.T) {
			var calls atomic.Int32
			f := remoteFixture(t, "operator", func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.WriteHeader(rejection)
					return
				}
				write(w, 202, ProviderOperation{ID: "op_new", MachineID: "m_new", Type: "create", State: "succeeded"})
			})
			failed := remoteCreate(t, f, f.bob, "rejected", "rejected-key")
			if failed.State != "failed" {
				t.Fatalf("first rejection state = %q, want failed", failed.State)
			}
			f.restart()
			replacement := remoteCreate(t, f, f.bob, "rejected", "replacement-key")
			if replacement.ID == failed.ID || replacement.SandboxID == failed.SandboxID ||
				replacement.State != "succeeded" || calls.Load() != 2 {
				t.Fatalf("rejected name was not released: failed=%+v replacement=%+v calls=%d", failed, replacement, calls.Load())
			}
		})
	}
}

func TestRemoteProviderBindingRejectsChangeWithAnyRemoteIntent(t *testing.T) {
	for _, kind := range []string{"remote-sandbox", "remote-operation"} {
		for _, state := range []string{"unknown", "failed"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				st, err := openStore(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer st.close()
				var cfg Config
				useLoopback(&cfg, "https://mock.example", "original")
				if err := bindRemoteIdentity(st, cfg); err != nil {
					t.Fatal(err)
				}
				if err := put(st.db, kind, "remote-intent", map[string]string{"state": state}); err != nil {
					t.Fatal(err)
				}
				for _, change := range []func(*Config){
					func(c *Config) { useLoopback(c, "https://mock.example", "replacement") },
					func(c *Config) { useLoopback(c, "https://different.example", "original") },
				} {
					changed := cfg
					change(&changed)
					if err := bindRemoteIdentity(st, changed); err == nil || !strings.Contains(err.Error(), "identity changed") {
						t.Fatalf("changed identity accepted with %s intent: %v", kind, err)
					}
					if err := bindRemoteIdentity(st, cfg); err != nil {
						t.Fatalf("rejected change altered original binding: %v", err)
					}
				}
			})
		}
	}
}
