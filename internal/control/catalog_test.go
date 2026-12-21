package control

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"modernc.org/sqlite"
)

func TestCatalogScopesAndTransportRedaction(t *testing.T) {
	for _, role := range []string{"operator", "viewer"} {
		t.Run(role, func(t *testing.T) {
			f := newFixture(t, role)
			n, device := f.readyNode()
			n.Address, n.PeerKey = "private-node-address", "private-node-peer"
			if err := put(f.s.store.db, "node", n.ID, n); err != nil {
				t.Fatal(err)
			}
			for _, subject := range []string{"alice", "bob"} {
				b := protocol.Sandbox{ID: "sbx-" + subject, Owner: subject, NodeID: n.ID}
				o := protocol.Operation{ID: "op-" + subject, Actor: subject, SandboxID: b.ID}
				if err := put(f.s.store.db, "sandbox", b.ID, b); err != nil {
					t.Fatal(err)
				}
				if err := put(f.s.store.db, "operation", o.ID, o); err != nil {
					t.Fatal(err)
				}
			}
			profile := protocol.StorageProfile{ID: "shared", Project: "poc", MetaURL: "rediss://metadata.example/1", SecretRef: "credential-reference"}
			if err := put(f.s.store.db, "storage", profile.ID, profile); err != nil {
				t.Fatal(err)
			}
			if err := put(f.s.store.db, "grant", "hidden-grant", protocol.Grant{ID: "hidden-grant", Actor: "private-signed-grant"}); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, token string
				count       int
			}{{"owner", f.alice, 2}, {role, f.bob, 1}} {
				status, body := f.request(f.client, tc.token, "GET", "/v1/catalog", "", nil)
				catalog := decode[struct {
					Nodes      []protocol.Node           `json:"nodes"`
					Sandboxes  []protocol.Sandbox        `json:"sandboxes"`
					Operations []protocol.Operation      `json:"operations"`
					Storage    []protocol.StorageProfile `json:"storage"`
				}](t, status, body, 200)
				if len(catalog.Nodes) != 1 || len(catalog.Sandboxes) != tc.count || len(catalog.Operations) != tc.count || !reflect.DeepEqual(catalog.Storage, []protocol.StorageProfile{profile}) {
					t.Fatalf("%s catalog scope differs: %+v", tc.name, catalog)
				}
				if tc.count == 1 && (catalog.Sandboxes[0].Owner != "bob" || catalog.Operations[0].Actor != "bob") {
					t.Fatalf("%s saw another member's resources", tc.name)
				}
				for _, hidden := range []string{n.Address, n.PeerKey, "private-signed-grant", "\"address\"", "\"peer_key\""} {
					if bytes.Contains(body, []byte(hidden)) {
						t.Fatalf("catalog leaked %q", hidden)
					}
				}
				for _, endpoint := range []struct {
					path string
					want any
				}{{"nodes", catalog.Nodes}, {"sandboxes", catalog.Sandboxes}, {"operations", catalog.Operations}, {"storage-profiles", catalog.Storage}} {
					status, existing := f.request(f.client, tc.token, "GET", "/v1/"+endpoint.path, "", nil)
					want := reflect.New(reflect.TypeOf(endpoint.want))
					if status != 200 || json.Unmarshal(existing, want.Interface()) != nil || !reflect.DeepEqual(endpoint.want, want.Elem().Interface()) {
						t.Fatalf("catalog differs from existing %s endpoint", endpoint.path)
					}
				}
			}
			status, _ := f.request(device, "", "GET", "/v1/catalog", "", nil)
			if status != 403 {
				t.Fatalf("device catalog status %d", status)
			}
			status, body := f.request(f.client, f.alice, "POST", "/v1/revocations", "", map[string]string{"kind": "member", "id": "bob"})
			decode[map[string]bool](t, status, body, 200)
			status, _ = f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
			if status != 403 {
				t.Fatalf("revoked member catalog status %d", status)
			}
		})
	}
}

func TestCatalogEmptyArraysAndSingleInventoryRead(t *testing.T) {
	f := newFixture(t, "viewer")
	trace := trackStoreQueries(t, f)
	status, body := f.request(f.client, f.bob, "GET", "/v1/catalog", "", nil)
	catalog := decode[map[string]any](t, status, body, 200)
	for _, key := range []string{"nodes", "sandboxes", "operations", "storage"} {
		items, ok := catalog[key].([]any)
		if !ok || len(items) != 0 {
			t.Fatalf("%s is not an empty JSON array: %s", key, body)
		}
	}
	queries, begins := trace.snapshot()
	if len(queries) != 2 || begins != 0 || !strings.HasPrefix(queries[1], "SELECT kind,id,data FROM objects") {
		t.Fatalf("catalog should authenticate and read inventory once: queries=%v begins=%d", queries, begins)
	}
}

// The wrapper observes real local SQLite calls, including transaction entry,
// without replacing SQL semantics or exercising a live control database.
type queryTrace struct {
	mu      sync.Mutex
	queries []string
	begins  int
	fail    string
}

func (q *queryTrace) snapshot() ([]string, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]string(nil), q.queries...), q.begins
}

type tracedDriver struct{ trace *queryTrace }

func (d tracedDriver) Open(name string) (driver.Conn, error) {
	c, err := (&sqlite.Driver{}).Open(name)
	if err != nil {
		return nil, err
	}
	return &tracedConn{Conn: c, trace: d.trace}, nil
}

type tracedConn struct {
	driver.Conn
	trace *queryTrace
}

func (c *tracedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.trace.mu.Lock()
	c.trace.queries = append(c.trace.queries, query)
	fail := c.trace.fail != "" && strings.Contains(query, c.trace.fail)
	c.trace.mu.Unlock()
	if fail {
		return nil, errors.New("injected query failure")
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *tracedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *tracedConn) Begin() (driver.Tx, error) {
	c.trace.mu.Lock()
	c.trace.begins++
	c.trace.mu.Unlock()
	return c.Conn.Begin()
}

func trackStoreQueries(t *testing.T, f *fixture) *queryTrace {
	t.Helper()
	trace := &queryTrace{}
	name := protocol.NewID("traced-sqlite")
	sql.Register(name, tracedDriver{trace: trace})
	db, err := sql.Open(name, filepath.Join(f.cfg.StateDir, "control.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err = f.s.store.db.pool.Close(); err != nil {
		t.Fatal(err)
	}
	f.s.store.db.pool = db
	return trace
}
