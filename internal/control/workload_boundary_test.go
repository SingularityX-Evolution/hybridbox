package control

import (
	"bytes"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func issuedLeaf(t *testing.T, s *Server, id protocol.WorkloadIdentity) *x509.Certificate {
	t.Helper()
	box := protocol.Sandbox{ID: "sandbox-a", Project: "project-a", Generation: 1, WorkloadIdentity: &id}
	credential, err := s.issueWorkload(s.store.db, box, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files []protocol.SecretFile
	if err := s.workload.open("credential", credential.Serial, credential.Envelope, &files); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.TargetPath != protocol.SecretRoot+"/mtls/client.crt" {
			continue
		}
		raw, err := file.Decode()
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatal("missing client PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.CheckSignatureFrom(s.workload.cert); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	t.Fatal("no client certificate")
	return nil
}

func TestWorkloadTrustConfiguration(t *testing.T) {
	f := newFixture(t, "operator")
	original := f.s.workload
	job := protocol.WorkloadIdentity{Labels: map[string]string{"job": "s", "version": "v1"}, TTLSeconds: 300}
	check := func(cn, domain, prefix, binding string, id protocol.WorkloadIdentity) {
		t.Helper()
		cert := issuedLeaf(t, f.s, id)
		if cert.Issuer.CommonName != cn || len(cert.URIs) != 2 ||
			cert.URIs[0].String() != "spiffe://"+domain+"/project-a/sandbox/sandbox-a" ||
			cert.URIs[1].String() != prefix+base64.RawURLEncoding.EncodeToString([]byte(binding)) {
			t.Fatalf("unexpected issuer or SAN: %v %v", cert.Issuer, cert.URIs)
		}
	}
	const binding = `{"instance":"sandbox-a","labels":{"job":"s","version":"v1"}}`
	check("Hybridbox workload CA", "hybridbox", "urn:hybridbox:workload:", binding, job)
	f.cfg.WorkloadCACN, f.cfg.WorkloadTrustDomain = "Hybridbox workload CA", "hybridbox"
	f.cfg.WorkloadURNPrefix, f.cfg.WorkloadKeyPrefix = "urn:hybridbox:workload:", "hybridbox/workload/v1/"
	f.restart()
	if !bytes.Equal(original.pem, f.s.workload.pem) || !bytes.Equal(original.digestKey, f.s.workload.digestKey) {
		t.Fatal("explicit defaults changed derived keys")
	}
	check(f.cfg.WorkloadCACN, f.cfg.WorkloadTrustDomain, f.cfg.WorkloadURNPrefix, binding, job)

	// Reconfigure only while the store has no process or credential records.
	f = newFixture(t, "operator")
	original = f.s.workload
	f.cfg.WorkloadCACN, f.cfg.WorkloadTrustDomain = "Jobs CA", "jobs.example.org"
	f.cfg.WorkloadURNPrefix, f.cfg.WorkloadKeyPrefix = "urn:example:jobs:", "example/jobs/v1/"
	f.restart()
	if bytes.Equal(original.key, f.s.workload.key) || bytes.Equal(original.digestKey, f.s.workload.digestKey) {
		t.Fatal("custom prefix did not separate derived keys")
	}
	check("Jobs CA", "jobs.example.org", "urn:example:jobs:", `{"instance":"sandbox-a","labels":{"job":"batch"}}`,
		protocol.WorkloadIdentity{Labels: map[string]string{"job": "batch"}, TTLSeconds: 60})
	f.restart() // The same custom binding remains valid after issuance.
}

func TestInvalidWorkloadTrustConfiguration(t *testing.T) {
	for _, cfg := range []Config{
		{WorkloadTrustDomain: "user@domain"}, {WorkloadTrustDomain: "a..b"}, {WorkloadTrustDomain: "example.com/path"},
		{WorkloadCACN: "CA\n"}, {WorkloadURNPrefix: "urn:example:job?:"}, {WorkloadURNPrefix: "http://example/"},
		{WorkloadKeyPrefix: "jobs/../"}, {WorkloadKeyPrefix: "jobs/v1"},
	} {
		if err := cfg.configureWorkloadPKI(); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestWorkloadPKIStartupBinding(t *testing.T) {
	const lookup = "SELECT value FROM settings WHERE key='workload_pki_identity'"
	for _, kind := range []string{"workload-credential", "managed-process"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "operator")
			var saved string
			if err := f.s.store.db.QueryRow(lookup).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			var identity workloadPKIIdentity
			if err := json.Unmarshal([]byte(saved), &identity); err != nil ||
				identity.CAPublicKeySHA256 != digestBytes(f.s.workload.cert.RawSubjectPublicKeyInfo) ||
				identity.TrustDomain != "hybridbox" || identity.CACN != "Hybridbox workload CA" || identity.URNPrefix != "urn:hybridbox:workload:" {
				t.Fatalf("unexpected binding: %s", saved)
			}
			if err := put(f.s.store.db, kind, "old-record", struct{}{}); err != nil {
				t.Fatal(err)
			}
			for _, unbound := range []bool{false, true} {
				if unbound {
					if _, err := f.s.store.db.Exec("DELETE FROM settings WHERE key='workload_pki_identity'"); err != nil {
						t.Fatal(err)
					}
				}
				f.http.Close()
				f.client.CloseIdleConnections()
				if err := f.s.Close(); err != nil {
					t.Fatal(err)
				}
				for _, change := range []func(*Config){
					func(c *Config) { c.WorkloadKeyPrefix = "other/jobs/v1/" },
					func(c *Config) { c.WorkloadTrustDomain = "other.example" },
					func(c *Config) { c.WorkloadCACN = "Other CA" },
					func(c *Config) { c.WorkloadURNPrefix = "urn:other:jobs:" },
				} {
					cfg := f.cfg
					change(&cfg)
					s, err := New(cfg)
					if s != nil {
						_ = s.Close()
					}
					if err == nil || !strings.Contains(err.Error(), "workload PKI identity") {
						t.Fatalf("expected PKI rejection, unbound=%t: %v", unbound, err)
					}
				}
				if unbound {
					st, err := openStore(f.cfg.StateDir)
					if err != nil {
						t.Fatal(err)
					}
					var value string
					err = st.db.QueryRow(lookup).Scan(&value)
					_ = st.close()
					if !errors.Is(err, sql.ErrNoRows) {
						t.Fatalf("rejected startup adopted legacy state: %v", err)
					}
				}
				f.start()
				var got string
				if err := f.s.store.db.QueryRow(lookup).Scan(&got); err != nil || got != saved {
					t.Fatalf("failed to preserve or adopt default binding: %s, %v", got, err)
				}
			}
		})
	}
}

func TestIssueWorkloadRevalidatesIdentity(t *testing.T) {
	f := newFixture(t, "operator")
	for _, id := range []*protocol.WorkloadIdentity{
		nil, {}, {Instance: "no-labels"}, {Labels: map[string]string{"Job": "batch"}},
		{Labels: map[string]string{"job": "batch"}, TTLSeconds: protocol.MaxWorkloadTTLSeconds + 1},
	} {
		box := protocol.Sandbox{ID: "sandbox-a", Project: "project-a", WorkloadIdentity: id}
		if _, err := f.s.issueWorkload(f.s.store.db, box, 60); err == nil {
			t.Fatalf("issued invalid identity: %+v", id)
		}
	}
	records, err := list[storedCredential](f.s.store.db, "workload-credential")
	if err != nil || len(records) != 0 {
		t.Fatalf("unexpected credentials: %d, %v", len(records), err)
	}
}
