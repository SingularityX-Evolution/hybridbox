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
	status, absent := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", missing)
	if status != 400 {
		t.Fatalf("missing secret accepted: %d", status)
	}
	foreign := protocol.StorageSecret{ID: "foreign-secret", Project: "other", Name: "hidden-name"}
	if err := put(f.s.store.db, "storage-secret", foreign.ID, foreign); err != nil {
		t.Fatal(err)
	}
	missing.ID, missing.Name = "foreign", "foreign"
	missing.JuiceFS.MetaURLSecretRef = foreign.ID
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", missing)
	errBody := decode[protocol.APIError](t, status, body, 400)
	if !bytes.Equal(absent, body) || errBody.Code != "invalid_secret_ref" || errBody.Message != "storage secret reference is unavailable" {
		t.Fatalf("cross-project secret not rejected safely: %d %s", status, body)
	}
	if rows, err := list[protocol.StorageProfile](f.s.store.db, "storage"); err != nil || len(rows) != 0 {
		t.Fatal("invalid profile persisted", err)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/storage-secrets", "", protocol.StorageSecret{ID: foreign.ID, Name: "local"})
	if status != 409 || bytes.Contains(body, []byte(foreign.Name)) || bytes.Contains(body, []byte(foreign.Project)) {
		t.Fatalf("foreign metadata disclosed: %d %s", status, body)
	}
	status, body = f.request(f.client, f.alice, "POST", "/v1/storage-secrets", "", map[string]string{"id": "bad", "name": "bad", "value": "must-not-echo"})
	if status != 400 || bytes.Contains(body, []byte("must-not-echo")) {
		t.Fatalf("metadata failure: %d %s", status, body)
	}
	rows, err := list[protocol.StorageSecret](f.s.store.db, "storage-secret")
	if err != nil || len(rows) != 1 || rows[0] != foreign {
		t.Fatal("metadata was changed", err)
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
	query := "PRAGMA user_version"
	if f.s.store.db.postgres {
		query = "SELECT version FROM control_schema"
	}
	if err := f.s.store.db.QueryRow(query).Scan(&version); err != nil || version != 3 {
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

func TestStorageLegacyReplayAndCatalog(t *testing.T) {
	f := newFixture(t, "viewer")
	p := protocol.StorageProfile{ID: "legacy", Project: "poc", Name: "legacy", MetaURL: "redis://metadata.example/0", SecretRef: "historical"}
	if err := put(f.s.store.db, "storage", p.ID, p); err != nil {
		t.Fatal(err)
	}
	post := func(want int) {
		t.Helper()
		status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
		if status != want {
			t.Fatalf("replay: %d %s", status, body)
		}
	}
	post(200)
	p.Name = "changed"
	post(400)
	p.ID = "new"
	post(400)
	registerStorageSecret(t, f, p.SecretRef)
	post(201)
	status, body := f.request(f.client, f.alice, "GET", "/v1/storage-secrets", "", nil)
	refs := decode[[]protocol.StorageSecret](t, status, body, 200)
	if len(refs) != 1 || refs[0].ID != p.SecretRef || refs[0].Project != p.Project {
		t.Fatal("metadata roundtrip")
	}
	p.ID, p.Name = "historical", "historical"
	bad := "https://hidden-user:hidden-pass@objects.example?key=hidden-query#hidden-fragment"
	p.MetaURL = bad
	p.LayerFS = &protocol.LayerFSConfig{Endpoint: bad}
	p.JuiceFS = &protocol.JuiceFSConfig{Endpoint: bad}
	p.OSSFS = &protocol.OSSFSConfig{Endpoint: bad}
	p.SSHFS = &protocol.SSHFSConfig{Host: bad}
	if err := put(f.s.store.db, "storage", p.ID, p); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/catalog", "/v1/storage-profiles", "/v1/storage-profiles/" + p.ID} {
		status, body = f.request(f.client, f.alice, "GET", path, "", nil)
		if status != 200 || bytes.Contains(body, []byte("hidden-")) || bytes.Count(body, []byte("https://objects.example")) != 4 {
			t.Fatalf("unsafe URL projection on %s", path)
		}
	}
	if publicStorageProfile(p).LayerFS.Endpoint == bad || p.LayerFS.Endpoint != bad {
		t.Fatal("projection mutated the original")
	}
}

func TestStorageDeleteLifecycle(t *testing.T) {
	f := newFixture(t, "viewer")
	n, c := f.readyNode()
	p := protocol.StorageProfile{ID: "shared", Name: "shared", MetaURL: "redis://metadata.example/0"}
	status, body := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", p)
	p = decode[protocol.StorageProfile](t, status, body, 201)
	b := spec(n.ID, "mounted")
	b.Mounts = []protocol.Mount{{Dataset: p.ID, Target: "/data/shared", Required: true}}
	status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes", "mount-create", b)
	op := decode[protocol.Operation](t, status, body, 202)
	report := func(state, observed string) {
		t.Helper()
		status, body := f.request(c, "", "POST", "/v1/nodes/self/reports", "", protocol.Report{Results: []protocol.OperationResult{{OperationID: op.ID, State: state, Runtime: protocol.RuntimeState{ID: op.SandboxID, State: observed, Ready: observed == "running", BootID: "boot"}}}})
		decode[protocol.ReportReceipt](t, status, body, 200)
	}
	poll := func(want int) {
		t.Helper()
		status, body := f.request(c, "", "GET", "/v1/nodes/self/commands", "", nil)
		d := decode[protocol.Desired](t, status, body, 200)
		if len(d.Commands) != 1 || d.Commands[0].Operation.ID != op.ID || len(d.Commands[0].StorageProfiles) != want {
			t.Fatal("cleanup command missing or invalid")
		}
	}
	remove := func(want int) {
		t.Helper()
		status, body := f.request(f.client, f.alice, "DELETE", "/v1/storage-profiles/"+p.ID, "", nil)
		if status != want {
			t.Fatalf("delete: %d %s", status, body)
		}
	}
	poll(1)
	report("succeeded", "running")
	status, body = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+op.SandboxID+"/actions", "mount-delete", protocol.ActionRequest{Action: "delete-compute", ExpectedRevision: 1})
	op = decode[protocol.Operation](t, status, body, 202)
	queued, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || queued.Desired != "deleted" || queued.Observed != "deleting" {
		t.Fatal("delete was not queued")
	}
	remove(409)
	poll(1)
	report("running", "running")
	remove(409)
	report("unknown", "deleted")
	remove(409)
	if _, err = f.s.store.db.Exec("DELETE FROM objects WHERE kind=$1 AND id=$2", "storage", p.ID); err != nil {
		t.Fatal(err)
	}
	poll(0)
	if err = put(f.s.store.db, "storage", p.ID, p); err != nil {
		t.Fatal(err)
	}
	report("succeeded", "deleted")
	remove(200)
}
