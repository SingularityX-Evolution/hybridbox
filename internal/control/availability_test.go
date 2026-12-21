package control

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestIdentityStorageFailuresAreUnavailableNotDenied(t *testing.T) {
	for _, query := range []string{"kind='revoked-member'", "SELECT data FROM objects"} {
		t.Run(query, func(t *testing.T) {
			f := newFixture(t, "operator")
			_, device := f.readyNode()
			trace := trackStoreQueries(t, f)
			trace.fail = query
			if query == "kind='revoked-member'" {
				// Identity uses a bounded projection; a failed authoritative
				// refresh invalidates it rather than using stale permissions.
				if err := f.s.refreshIdentityPolicy(context.Background(), time.Now()); err == nil {
					t.Fatal("expected policy refresh failure")
				}
				status, body := f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
				assertDatabaseUnavailable(t, status, body)
			}
			for _, path := range []string{"/v1/nodes/self/commands", "/v1/nodes/self/reports"} {
				method := "GET"
				var payload any
				if strings.HasSuffix(path, "reports") {
					method, payload = "POST", protocol.Report{}
				}
				status, body := f.request(device, "", method, path, "", payload)
				assertDatabaseUnavailable(t, status, body)
			}
		})
	}
}

func TestAgentRetriesDatabaseOutageAndStillExitsOnRevocation(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		name := "transient-database-outage"
		if revoked {
			name = "real-owner-revocation"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			trace := trackStoreQueries(t, f)
			if revoked {
				if err := put(f.s.store.db, "revoked-member", n.Owner, n.Owner); err != nil {
					t.Fatal(err)
				}
			}
			var reports atomic.Int32
			recovered := make(chan struct{}, 1)
			handler := f.s.Handler()
			f.http.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/reports") {
					attempt := reports.Add(1)
					trace.mu.Lock()
					if !revoked && attempt <= 2 {
						trace.fail = "SELECT data FROM objects"
					} else {
						trace.fail = ""
					}
					trace.mu.Unlock()
				}
				handler.ServeHTTP(w, r)
				if strings.HasSuffix(r.URL.Path, "/commands") {
					select {
					case recovered <- struct{}{}:
					default:
					}
				}
			})
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			writeFile := func(name string, value []byte) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, value, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			cert := device.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
			key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			cfg := agent.Config{StateDir: dir, PollInterval: time.Second,
				HelperPath:      writeFile("helper", []byte("unused test helper")),
				EnvironmentFile: writeFile("environments.json", []byte(`[{"id":"test","arch":"arm64","image":"https://example.test/image","image_sha256":"`+strings.Repeat("a", 64)+`"}]`)),
				// This nonexistent executable prevents touching an installed Lima or VM.
				LimaBinary: filepath.Join(dir, "no-host-runtime"),
				Client: client.Config{URL: f.http.URL, Project: n.Project, NodeID: n.ID,
					CAFile:   writeFile("ca.pem", f.s.caPEM),
					CertFile: writeFile("device.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
					KeyFile:  writeFile("device-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}}
			writeFile("grant-public-key", []byte(f.s.publicKey()))
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- agent.Run(ctx, cfg) }()
			if revoked {
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), "403 forbidden") || reports.Load() != 1 {
						t.Fatalf("real revocation did not stop node: reports=%d err=%v", reports.Load(), err)
					}
				case <-ctx.Done():
					t.Fatal("revoked node kept running")
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("temporary database failure stopped agent: %v", err)
			case <-ctx.Done():
				t.Fatal("node did not recover after database became available")
			case <-recovered:
			}
			cancel()
			if err := <-done; err != nil || reports.Load() < 3 {
				t.Fatalf("node did not retry and recover: reports=%d err=%v", reports.Load(), err)
			}
		})
	}
}

func assertDatabaseUnavailable(t *testing.T, status int, body []byte) {
	t.Helper()
	var api protocol.APIError
	if err := json.Unmarshal(body, &api); err != nil || status != http.StatusServiceUnavailable || api.Code != "database_unavailable" {
		t.Fatalf("database failure must be retryable availability error: status=%d body=%s err=%v", status, body, err)
	}
	if strings.Contains(string(body), "injected") || strings.Contains(string(body), "SELECT") {
		t.Fatal("database error detail leaked")
	}
}

func TestMissingOrRevokedIdentityRemainsForbidden(t *testing.T) {
	for _, reason := range []string{"missing-node", "revoked-node", "revoked-member", "non-member"} {
		t.Run(reason, func(t *testing.T) {
			f := newFixture(t, "operator")
			n, device := f.readyNode()
			switch reason {
			case "missing-node":
				if _, err := f.s.store.db.Exec("DELETE FROM objects WHERE kind='node' AND id=$1", n.ID); err != nil {
					t.Fatal(err)
				}
			case "revoked-node":
				n.Revoked = true
				if err := put(f.s.store.db, "node", n.ID, n); err != nil {
					t.Fatal(err)
				}
			case "revoked-member":
				if err := put(f.s.store.db, "revoked-member", "alice", "alice"); err != nil {
					t.Fatal(err)
				}
			case "non-member":
				delete(f.s.cfg.Members, "alice")
			}
			status, body := f.request(device, "", "GET", "/v1/nodes/self/commands", "", nil)
			if status != http.StatusForbidden {
				t.Fatalf("real denial changed: %d %s", status, body)
			}
			if reason == "revoked-member" || reason == "non-member" {
				// These test fixtures edit storage/configuration directly rather
				// than using the revocation API's synchronous invalidation.
				if err := f.s.refreshIdentityPolicy(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
				status, body = f.request(f.client, f.alice, "GET", "/v1/identity", "", nil)
				if status != http.StatusForbidden {
					t.Fatalf("real user denial changed: %d %s", status, body)
				}
			}
		})
	}
}

func TestEnrollmentDatabaseFailureDoesNotConsumeOrDenyToken(t *testing.T) {
	for _, query := range []string{"FROM enrollments", "kind='revoked-member'"} {
		t.Run(query, func(t *testing.T) {
			f := newFixture(t, "operator")
			token := f.enrollment(60)
			csr, _ := makeCSR(t)
			request := protocol.EnrollmentRequest{Name: "retry-enrollment", Token: token, CSR: csr}
			trace := trackStoreQueries(t, f)
			trace.fail = query
			status, body := f.request(f.client, "", "POST", "/v1/nodes/enroll", "", request)
			assertDatabaseUnavailable(t, status, body)
			trace.mu.Lock()
			trace.fail = ""
			trace.mu.Unlock()
			status, body = f.request(f.client, "", "POST", "/v1/nodes/enroll", "", request)
			decode[protocol.EnrollmentResponse](t, status, body, http.StatusCreated)
		})
	}
}
