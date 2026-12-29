package control

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func registerStorageSecret(t *testing.T, f *fixture, id string) {
	t.Helper()
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-secrets", "", protocol.StorageSecret{ID: id, Name: id})
	decode[protocol.StorageSecret](t, status, body, 201)
}

func TestTypedStorageProfileAPIAndSecretOwnership(t *testing.T) {
	f := newFixture(t, "viewer")
	for _, ref := range []string{"layer-dsn", "layer-access", "layer-secret", "ssh-known", "ssh-key", "oss-access", "oss-secret", "juice-meta"} {
		registerStorageSecret(t, f, ref)
	}
	profiles := []protocol.StorageProfile{
		{ID: "layer", Name: "layer", Driver: protocol.StorageDriverLayerFS, LayerFS: &protocol.LayerFSConfig{StoreName: "agents", StoreDSNSecretRef: "layer-dsn", AccessKeySecretRef: "layer-access", SecretKeySecretRef: "layer-secret", Bucket: "agent-data"}},
		{ID: "juice", Name: "juice", Driver: protocol.StorageDriverJuiceFS, JuiceFS: &protocol.JuiceFSConfig{VolumeName: "shared", MetaURLSecretRef: "juice-meta"}},
		{ID: "ssh", Name: "ssh", Driver: protocol.StorageDriverSSHFS, SSHFS: &protocol.SSHFSConfig{Host: "storage.example", User: "agent", RemotePath: "/srv/data", KnownHostsSecretRef: "ssh-known", PrivateKeySecretRef: "ssh-key"}},
		{ID: "oss", Name: "oss", Driver: protocol.StorageDriverOSSFS, OSSFS: &protocol.OSSFSConfig{Endpoint: "https://objects.example", Bucket: "agent-data", AccessKeyIDSecretRef: "oss-access", SecretAccessKeySecretRef: "oss-secret"}},
	}
	for _, p := range profiles {
		status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
		got := decode[protocol.StorageProfile](t, status, body, 201)
		if got.Project != "poc" || got.Driver != p.Driver {
			t.Fatalf("profile not normalized: %+v", got)
		}
		if p.Driver == protocol.StorageDriverSSHFS && (got.SSHFS.Port != 22 || got.SSHFS.StrictHostKeyChecking != "yes") {
			t.Fatalf("SSH safety defaults missing: %+v", got.SSHFS)
		}
		status, body = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
		decode[protocol.StorageProfile](t, status, body, 200)
		status, body = f.request(f.client, f.alice, "GET", "/v1/storage-profiles/"+p.ID, "", nil)
		decode[protocol.StorageProfile](t, status, body, 200)
	}
	status, body := f.request(f.client, f.alice, "GET", "/v1/storage-profiles", "", nil)
	var listed []protocol.StorageProfile
	if err := json.Unmarshal(body, &listed); err != nil || status != 200 || len(listed) != 4 {
		t.Fatalf("list failed: %d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "DELETE", "/v1/storage-profiles/layer", "", nil)
	if status != 200 {
		t.Fatalf("delete failed: %d %s", status, body)
	}
	status, _ = f.request(f.client, f.alice, "GET", "/v1/storage-profiles/layer", "", nil)
	if status != 404 {
		t.Fatalf("deleted profile still visible: %d", status)
	}
}

func TestStorageSecretReferenceFailClosed(t *testing.T) {
	f := newFixture(t, "viewer")
	missing := protocol.StorageProfile{ID: "missing", Name: "missing", Driver: protocol.StorageDriverJuiceFS, JuiceFS: &protocol.JuiceFSConfig{VolumeName: "shared", MetaURLSecretRef: "does-not-exist"}}
	status, _ := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", missing)
	if status != 400 {
		t.Fatalf("missing secret accepted: %d", status)
	}
	foreign := protocol.StorageSecret{ID: "foreign-secret", Project: "other", Name: "foreign-secret"}
	if err := put(f.s.store.db, "storage-secret", foreign.ID, foreign); err != nil {
		t.Fatal(err)
	}
	missing.ID, missing.Name = "foreign", "foreign"
	missing.JuiceFS.MetaURLSecretRef = foreign.ID
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", missing)
	if status != 403 || bytes.Contains(body, []byte("secret-value")) {
		t.Fatalf("cross-project secret not rejected safely: %d %s", status, body)
	}
}

func TestStorageProfileLegacyCompatibilityAndFailClosedValidation(t *testing.T) {
	f := newFixture(t, "viewer")
	legacy := protocol.StorageProfile{ID: "legacy", Name: "legacy", MetaURL: "postgres://metadata.example/hybridbox"}
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", legacy)
	got := decode[protocol.StorageProfile](t, status, body, 201)
	if got.Driver != "" || got.MetaURL != legacy.MetaURL || got.JuiceFS != nil {
		t.Fatalf("legacy profile shape changed: %+v", got)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", legacy)
	decode[protocol.StorageProfile](t, status, body, 200)
	unsafe := protocol.StorageProfile{ID: "unsafe-old", Name: "unsafe-old", Project: "poc", MetaURL: "postgres://user:unique-secret@metadata.example/db?token=another-secret"}
	if err := put(f.s.store.db, "storage", unsafe.ID, unsafe); err != nil {
		t.Fatal(err)
	}
	status, body = f.request(f.client, f.alice, "GET", "/v1/storage-profiles", "", nil)
	if status != 200 || bytes.Contains(body, []byte("unique-secret")) || bytes.Contains(body, []byte("another-secret")) {
		t.Fatalf("historical credentials reflected: %d %s", status, body)
	}
	var version int
	if err := f.s.store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 3 {
		t.Fatalf("schema changed: %d %v", version, err)
	}
	for _, p := range []protocol.StorageProfile{
		{ID: "unknown", Name: "unknown", Driver: "unknown", MetaURL: "postgres://metadata.example/hybridbox"},
		{ID: "ssh", Name: "ssh", Driver: protocol.StorageDriverSSHFS, SSHFS: &protocol.SSHFSConfig{Host: "storage.example", User: "agent", RemotePath: "/srv", PrivateKeySecretRef: "key", KnownHostsSecretRef: "known", StrictHostKeyChecking: "no"}},
		{ID: "typed", Name: "typed", Driver: protocol.StorageDriverJuiceFS, MetaURL: "postgres://metadata.example/hybridbox"},
	} {
		status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
		if status != 400 {
			t.Fatalf("invalid typed profile accepted: %+v", p)
		}
	}
	status, _ = f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", json.RawMessage(`{"id":"bad","name":"bad","driver":"ossfs","unknown":"swallowed"}`))
	if status != 400 {
		t.Fatalf("unknown JSON field accepted: %d", status)
	}
}
