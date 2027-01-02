package control

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
	"github.com/tailscale/tailcat"
)

func safeStorageReply(t *testing.T, raw []byte, markers ...string) {
	t.Helper()
	for _, value := range append(markers, `"credentials"`, `"ciphertext"`, `"wrapped_dek"`, `"dek"`, `"VALUE"`) {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatal("private data in storage response")
		}
	}
}

func TestStorageMarketplace(t *testing.T) {
	f := newFixture(t, "viewer")
	const catalog = "/v1/storage-plugins"
	if status, _ := f.request(f.client, "", "GET", catalog, "", nil); status != 401 {
		t.Fatal("anonymous catalog")
	}
	status, raw := f.request(f.client, f.bob, "GET", catalog, "", nil)
	plugins := decode[protocol.StoragePluginCatalog](t, status, raw, 200)
	if plugins.ManagedCredentialsSupported || len(plugins.Plugins) != 5 {
		t.Fatal("invalid catalog")
	}
	for i, id := range []string{"layerfs", "nervafs", "juicefs", "ossfs", "sshfs"} {
		p := plugins.Plugins[i]
		if p.ID != id || p.Driver != id || p.Featured != (i == 0) || p.Instantiable != (i != 1) || p.DefaultMountPrefix != "/data" || !slices.Equal(p.SupportedCredentialModes, []string{"managed", "node_local"}) || p.Summary == "" || p.DisplayName == "" {
			t.Fatal("plugin metadata", id)
		}
		if i == 1 {
			if p.Status != "coming_soon" || len(p.SecretFields)+len(p.ConfigFields) != 0 {
				t.Fatal("preview metadata")
			}
		} else if p.Status != "available" || len(p.SecretFields) == 0 || len(p.ConfigFields) == 0 {
			t.Fatal("missing plugin schema")
		}
		for _, field := range append(p.ConfigFields, p.SecretFields...) {
			if field.Key == "" || field.Description == "" || field.Label == "" || field.InputKind == "" || field.Placeholder == "" {
				t.Fatal("incomplete schema")
			}
		}
	}
	marker := rand.Text()
	for _, path := range []string{"/v1/storage-profiles", "/v1/storage-secrets", "/v1/sandboxes"} {
		var body any = map[string]any{"driver": "nervafs", "name": "preview", "id": "preview", "credentials": map[string]string{"key": marker}}
		if path == "/v1/sandboxes" {
			body = protocol.Sandbox{Mounts: []protocol.Mount{{Driver: "nervafs"}}}
		}
		status, raw := f.request(f.client, f.alice, "POST", path, "preview", body)
		safeStorageReply(t, raw, marker)
		if decode[protocol.APIError](t, status, raw, 400).Code != "storage_plugin_coming_soon" {
			t.Fatal("preview accepted", path)
		}
	}
	for _, path := range []string{"/v1/storage-profiles", "/v1/storage-secrets"} {
		body := map[string]any{"driver": "layerfs", "id": "data", "name": "data", "credentials": map[string]string{"store_dsn": marker}}
		status, raw := f.request(f.client, f.alice, "POST", path, "", body)
		safeStorageReply(t, raw, marker)
		if decode[protocol.APIError](t, status, raw, 503).Code != "kek_not_configured" {
			t.Fatal("missing KEK not reported")
		}
		body["credentials"] = map[string]string{"store_dsn": marker + "\n"}
		status, raw = f.request(f.client, f.alice, "POST", path, "", body)
		safeStorageReply(t, raw, marker)
		if decode[protocol.APIError](t, status, raw, 400).Code != "invalid_credentials" {
			t.Fatal("invalid single-line credential accepted")
		}
		for _, bad := range []any{map[string]any{marker: marker}, map[string]any{"name": strings.Repeat("x", protocol.MaxStorageRequest)}, map[string]any{"id": "data", "name": "data", "credentials": map[string]string{marker: marker}}} {
			status, raw = f.request(f.client, f.alice, "POST", path, "", bad)
			safeStorageReply(t, raw, marker)
			if status != 400 {
				t.Fatal("invalid request accepted", path)
			}
		}
	}
	for _, kind := range []string{"storage", "storage-secret", storageEnvelopeKind} {
		if rows, err := list[json.RawMessage](f.s.store.db, kind); err != nil || len(rows) != 0 {
			t.Fatal("failed request persisted state")
		}
	}
}

func storageSpec(name, value string) map[string]any {
	return map[string]any{"driver": "layerfs", "name": name, "config": map[string]string{"store_name": "data"}, "credentials": map[string]string{"store_dsn": value}}
}

func TestManagedStorageLifecycle(t *testing.T) {
	f, mgr := newSnapshotFixture(t, "viewer", 0, 0)
	const profiles = "/v1/storage-profiles"
	const secrets = "/v1/storage-secrets"
	first, next := rand.Text(), rand.Text()
	request := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := f.request(f.client, f.alice, method, path, "", body)
		safeStorageReply(t, raw, first, next)
		if status != want {
			t.Fatalf("%s %s returned %d want %d", method, path, status, want)
		}
		return raw
	}
	count := func(want int) {
		t.Helper()
		for _, kind := range []string{"storage-secret", storageEnvelopeKind} {
			rows, err := list[json.RawMessage](f.s.store.db, kind)
			if err != nil || len(rows) != want {
				t.Fatalf("unexpected %s count %d", kind, len(rows))
			}
			for _, row := range rows {
				if bytes.Contains(row, []byte(first)) || bytes.Contains(row, []byte(next)) {
					t.Fatal("plaintext on disk")
				}
			}
		}
	}
	if !bytes.Contains(request("GET", "/v1/storage-plugins", nil, 200), []byte(`"managed_credentials_supported":true`)) {
		t.Fatal("KEK not advertised")
	}
	bad := storageSpec("bad", first)
	bad["config"] = map[string]string{"store_name": "-invalid"}
	request("POST", profiles, bad, 400)
	bad["config"] = map[string]string{"store_name": "data", "store_dsn": first}
	request("POST", profiles, bad, 400)
	bad = storageSpec("bad", first)
	bad["credentials"] = map[string]string{"store_dsn": first, "secret_key": next}
	request("POST", profiles, bad, 400)
	count(0)
	var p protocol.StorageProfile
	if json.Unmarshal(request("POST", profiles, storageSpec("one", first), 201), &p) != nil || p.CredentialMode != "managed" || p.StorageCredentialInfo == nil || p.KEKID != mgr.kek.ActiveKeyID() || !p.HasCredentials || p.CreatedAt.IsZero() || !slices.Equal(p.FieldKeys, []string{"store_dsn"}) || !protocol.ValidID(p.SecretID) {
		t.Fatal("missing metadata")
	}
	request("POST", profiles, storageSpec("two", next), 201)
	request("POST", profiles, storageSpec("one", next), 409)
	count(2)
	for _, path := range []string{profiles, profiles + "/one", secrets, secrets + "/" + p.SecretID, "/v1/catalog"} {
		request("GET", path, nil, 200)
	}
	env, err := get[storageEnvelope](f.s.store.db, storageEnvelopeKind, p.SecretID)
	if err != nil || len(env.Ciphertext) == 0 || env.WrappedDEK == "" || !env.AutoOwned {
		t.Fatal("missing credential envelope")
	}
	secret, err := get[protocol.StorageSecret](f.s.store.db, "storage-secret", p.SecretID)
	if err != nil {
		t.Fatal("missing metadata")
	}
	for _, field := range []string{"project", "id", "driver", "ciphertext"} {
		changed, tampered := secret, env
		switch field {
		case "project":
			changed.Project = "other"
		case "id":
			changed.ID = "other"
		case "driver":
			changed.Driver = "juicefs"
		case "ciphertext":
			tampered.Ciphertext = bytes.Clone(env.Ciphertext)
			tampered.Ciphertext[0] ^= 1
		}
		if plain, err := tampered.open(mgr.kek, changed); err == nil || plain != nil {
			t.Fatal("tamper accepted", field)
		}
	}
	shared := storageSpec("shared", first)
	delete(shared, "credentials")
	shared["secret_id"] = p.SecretID
	request("POST", profiles, shared, 201)
	request("DELETE", profiles+"/one", nil, 200)
	count(2)
	request("PUT", secrets+"/"+p.SecretID, map[string]any{"credentials": map[string]string{"store_dsn": next}}, 200)
	rotated, err := get[storageEnvelope](f.s.store.db, storageEnvelopeKind, p.SecretID)
	if err != nil || bytes.Equal(env.Ciphertext, rotated.Ciphertext) || rotated.WrappedDEK == env.WrappedDEK {
		t.Fatal("key or ciphertext reused")
	}
	raw, err := rotated.open(mgr.kek, secret)
	defer clear(raw)
	if err != nil || !bytes.Contains(raw, []byte(next)) || bytes.Contains(raw, []byte(first)) {
		t.Fatal("rotation failed")
	}
	request("DELETE", profiles+"/shared", nil, 200)
	count(1)
	request("DELETE", profiles+"/two", nil, 200)
	count(0)
	// An independently registered credential is retained after its final use.
	request("POST", secrets, map[string]any{"driver": "layerfs", "id": "manual", "name": "manual", "credentials": map[string]string{"store_dsn": next}}, 201)
	shared["secret_id"] = "manual"
	request("POST", profiles, shared, 201)
	request("DELETE", profiles+"/shared", nil, 200)
	count(1)
	// Fail after both managed records are inserted to exercise real rollback.
	err = f.s.tx(func(tx *storeTx) error {
		if err := storeManagedSecret(tx, secret, env); err != nil {
			return err
		}
		return sql.ErrTxDone
	})
	if !errors.Is(err, sql.ErrTxDone) {
		t.Fatal("transaction did not abort")
	}
	count(1)
}

func TestManagedStorageDelivery(t *testing.T) {
	f, mgr := newSnapshotFixture(t, "viewer", 0, 0)
	keys := map[string]string{}
	activate := func(id string) {
		t.Helper()
		if keys[id] == "" {
			var key [32]byte
			rand.Read(key[:])
			keys[id] = hex.EncodeToString(key[:])
		}
		spec, _ := json.Marshal(map[string]any{"active_key_id": id, "keys": keys})
		defer clear(spec)
		ring, err := snapshot.ParseKEKRing(spec)
		if err != nil {
			t.Fatal("invalid test keyring")
		}
		f.s.mu.Lock()
		mgr.kek = ring
		f.s.mu.Unlock()
	}
	activate("k1")
	marker := rand.Text()
	status, raw := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", storageSpec("one", marker))
	safeStorageReply(t, raw, marker)
	p := decode[protocol.StorageProfile](t, status, raw, 201)
	if p.StorageCredentialInfo == nil || p.KEKID != "k1" {
		t.Fatal("initial KEK not recorded")
	}
	n, b := volumeNode(t, f, "", "mount")
	other, _ := volumeNode(t, f, "", "other")
	b.Mounts = []protocol.Mount{{Dataset: p.ID, Target: "/data/one", Required: true}}
	// Exercise all Protocol v1 field names over actual authenticated HTTP.
	credentials := map[string]map[string]string{}
	profiles := map[string]protocol.StorageProfile{}
	for _, plugin := range protocol.StoragePlugins(true).Plugins {
		if !plugin.Instantiable {
			continue
		}
		fields := map[string]any{}
		for _, field := range plugin.ConfigFields {
			if field.Key == "host_key_fingerprint" {
				continue
			}
			var value any = field.Placeholder
			switch field.InputKind {
			case "integer":
				value = 2222
			case "boolean":
				value = true
			}
			fields[field.Key] = value
		}
		values := map[string]string{}
		for _, field := range plugin.SecretFields {
			values[field.Key] = rand.Text()
		}
		body := map[string]any{"name": plugin.ID, "driver": plugin.ID, "credentials": values, "config": fields}
		code, data := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", body)
		for _, value := range values {
			safeStorageReply(t, data, value)
		}
		profile := decode[protocol.StorageProfile](t, code, data, 201)
		credentials[profile.ID] = values
		profiles[profile.ID] = profile
		b.Mounts = append(b.Mounts, protocol.Mount{Dataset: profile.ID, Driver: plugin.ID, Target: "/data/" + plugin.ID})
	}

	queue := func(want int) []byte {
		t.Helper()
		status, raw := f.request(f.client, f.alice, "POST", "/v1/sandboxes", protocol.NewID("create"), b)
		safeStorageReply(t, raw, marker)
		if status != want {
			t.Fatalf("create status %d want %d", status, want)
		}
		return raw
	}
	save := func(kind, id string, v any) {
		t.Helper()
		if err := put(f.s.store.db, kind, id, v); err != nil {
			t.Fatal(err)
		}
	}
	b.SecurityTier = "s0"
	if !bytes.Contains(queue(403), []byte("managed_storage_requires_trusted_node")) {
		t.Fatal("S0 policy missing")
	}
	b.SecurityTier = ""
	untrusted := n.node
	untrusted.TrustTier = "s0"
	save("node", untrusted.ID, untrusted)
	queue(403)
	save("node", n.node.ID, n.node)
	op := decode[protocol.Operation](t, 202, queue(202), 202)
	box, err := get[protocol.Sandbox](f.s.store.db, "sandbox", op.SandboxID)
	if err != nil || box.SecurityTier != "s1" {
		t.Fatal("missing controlled assignment")
	}
	scope := protocol.StorageCredentialRequest{NodeID: n.node.ID, Project: box.Project, SandboxID: box.ID, Generation: box.Generation, ProfileID: p.ID, SecretID: p.SecretID}
	route := "/v1/nodes/self/storage-credentials"
	proof := func(node volumeWriter) string {
		return fmt.Sprintf("?instance_id=%s&lease_epoch=%d", node.InstanceID, node.NodeLeaseEpoch)
	}
	fetch := func(c *http.Client, token, query string, q protocol.StorageCredentialRequest, want int) {
		t.Helper()
		status, raw := f.request(c, token, "POST", route+query, "", q)
		defer clear(raw)
		if status != want {
			t.Fatalf("delivery status %d want %d", status, want)
		}
		if want != 200 {
			safeStorageReply(t, raw, marker)
			return
		}
		var values map[string]string
		if json.Unmarshal(raw, &values) != nil || len(values) != 1 || values["store_dsn"] != marker {
			t.Fatal("wrong credential material")
		}
	}
	fetch(n.http, "", proof(n), scope, 200)
	for id, profile := range profiles {
		req := scope
		req.ProfileID, req.SecretID = id, profile.SecretID
		code, data := f.request(n.http, "", "POST", route+proof(n), "", req)
		var got map[string]string
		if code != 200 || json.Unmarshal(data, &got) != nil || !maps.Equal(got, credentials[id]) {
			t.Fatal("delivery schema mismatch", id)
		}
		clear(data)
		clear(got)
	}
	activate("k2")
	fetch(n.http, "", proof(n), scope, 200)
	updated := rand.Text()
	status, raw = f.request(f.client, f.alice, "PUT", "/v1/storage-secrets/"+p.SecretID, "", map[string]any{"credentials": map[string]string{"store_dsn": updated}})
	safeStorageReply(t, raw, marker, updated)
	rotated := decode[protocol.StorageSecret](t, status, raw, 200)
	if rotated.StorageCredentialInfo == nil || rotated.KEKID != "k2" {
		t.Fatal("rotation did not use the new key")
	}
	delete(keys, "k1")
	activate("k2")
	marker = updated
	fetch(n.http, "", proof(n), scope, 200)
	historical := scope
	historical.ProfileID, historical.SecretID = profiles["layerfs"].ID, profiles["layerfs"].SecretID
	fetch(n.http, "", proof(n), historical, 403)
	status, raw = f.request(n.http, "", "GET", "/v1/nodes/self/commands"+proof(n), "", nil)
	safeStorageReply(t, raw, marker)
	for _, values := range credentials {
		for _, value := range values {
			safeStorageReply(t, raw, value)
		}
	}
	if status != 200 {
		t.Fatal("command fetch failed")
	}
	fetch(f.client, f.alice, proof(n), scope, 403)
	fetch(n.http, "", "", scope, 403)
	fetch(n.http, "", proof(other), scope, 403)
	wrong := scope
	wrong.NodeID = other.node.ID
	fetch(other.http, "", proof(other), wrong, 403)
	for _, field := range []string{"project", "sandbox", "generation", "profile", "secret", "node"} {
		wrong = scope
		switch field {
		case "project":
			wrong.Project = "other"
		case "sandbox":
			wrong.SandboxID = "other"
		case "generation":
			wrong.Generation++
		case "profile":
			wrong.ProfileID = "other"
		case "secret":
			wrong.SecretID = "other"
		case "node":
			wrong.NodeID = other.node.ID
		}
		fetch(n.http, "", proof(n), wrong, 403)
	}
	for _, field := range []string{"ephemeral", "s0", "stopped", "stopping", "revoked", "unassigned", "unmounted", "project", "revision"} {
		changed := box
		switch field {
		case "ephemeral":
			changed.WorkDiskPolicy = protocol.Ephemeral
		case "s0":
			changed.SecurityTier = "s0"
		case "stopped":
			changed.Observed = "stopped"
		case "stopping":
			changed.Desired = "stopped"
		case "revoked":
			changed.AccessRevoked = true
		case "unassigned":
			changed.NodeID = ""
		case "unmounted":
			changed.Mounts = nil
		case "revision":
			changed.Revision++
		case "project":
			changed.Project = "other"
		}
		save("sandbox", box.ID, changed)
		fetch(n.http, "", proof(n), scope, 403)
	}
	save("sandbox", box.ID, box)
	save("node", n.node.ID, untrusted)
	fetch(n.http, "", proof(n), scope, 403)
	untrusted.TrustTier = ""
	untrusted.OwnerKind = "community"
	save("node", n.node.ID, untrusted)
	fetch(n.http, "", proof(n), scope, 403)
	save("node", n.node.ID, n.node)
	lease, err := get[protocol.NodeLease](f.s.store.db, "node-lease", n.node.ID)
	if err != nil {
		t.Fatal(err)
	}
	expired := lease
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	save("node-lease", n.node.ID, expired)
	fetch(n.http, "", proof(n), scope, 403)
	save("node-lease", n.node.ID, lease)
	n.report(t, f, op, "running")
	// A lifecycle-only report clears the listener. Require a fresh access
	// verification before the running assignment can fetch again.
	fetch(n.http, "", proof(n), scope, 403)
	save("node", n.node.ID, n.node)
	fetch(n.http, "", proof(n), scope, 200)
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.ID+"/actions", "stop-mount", protocol.ActionRequest{Action: "stop", ExpectedRevision: box.Revision})
	stop := decode[protocol.Operation](t, status, raw, 202)
	fetch(n.http, "", proof(n), scope, 403)
	n.report(t, f, stop, "stopped")
	stopped, err := get[protocol.Sandbox](f.s.store.db, "sandbox", box.ID)
	if err != nil {
		t.Fatal(err)
	}
	stopped.SecurityTier = "s0"
	save("sandbox", box.ID, stopped)
	status, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes/"+box.ID+"/actions", "start-mount", protocol.ActionRequest{Action: "start", ExpectedRevision: stopped.Revision})
	if status != 403 || !bytes.Contains(raw, []byte("managed_storage_requires_trusted_node")) {
		t.Fatalf("S0 start status %d", status)
	}
}

func TestManagedStorageStartup(t *testing.T) {
	for _, tc := range []struct{ outcome, observed string }{
		{"cancelled", "provisioning"}, {"failed", "provisioning"}, {"failed", "starting"},
	} {
		t.Run(tc.outcome+"-"+tc.observed, func(t *testing.T) {
			f, _ := newSnapshotFixture(t, "viewer", 0, 0)
			marker := rand.Text()
			code, raw := f.request(f.client, f.alice, "POST", "/v1/storage-profiles", "", storageSpec("files", marker))
			safeStorageReply(t, raw, marker)
			p := decode[protocol.StorageProfile](t, code, raw, 201)
			n, b := volumeNode(t, f, "", "startup")
			// Keep the verified listener and lease live across all reports.
			peer := tailcat.NewPrivateKey()
			n.node.Address, n.node.PeerKey = string(peer.Public.Addr()), peer.Private.Public().String()
			db := f.s.store.db
			if err := put(db, "node", n.node.ID, n.node); err != nil {
				t.Fatal("could not prepare listener")
			}
			b.Mounts = []protocol.Mount{{Dataset: p.ID, Target: "/data/files", Required: true}}
			code, raw = f.request(f.client, f.alice, "POST", "/v1/sandboxes", protocol.NewID("create"), b)
			op := decode[protocol.Operation](t, code, raw, 202)
			box, err := get[protocol.Sandbox](db, "sandbox", op.SandboxID)
			if err != nil || op.State != "pending" || box.Observed != "provisioning" {
				t.Fatal("missing pending startup")
			}
			scope := protocol.StorageCredentialRequest{NodeID: n.node.ID, Project: box.Project, SandboxID: box.ID, Generation: box.Generation, ProfileID: p.ID, SecretID: p.SecretID}
			path := fmt.Sprintf("/v1/nodes/self/storage-credentials?instance_id=%s&lease_epoch=%d", n.InstanceID, n.NodeLeaseEpoch)
			fetch := func(want int) {
				t.Helper()
				status, data := f.request(n.http, "", "POST", path, "", scope)
				defer clear(data)
				if status != want || (want == 200 && !bytes.Contains(data, []byte(marker))) {
					t.Fatalf("unexpected startup delivery status %d, want %d", status, want)
				}
				if want == 403 {
					safeStorageReply(t, data, marker)
				}
			}
			report := func(results ...protocol.OperationResult) {
				t.Helper()
				req := protocol.Report{InstanceID: n.InstanceID, LeaseEpoch: n.NodeLeaseEpoch, Address: n.node.Address, PeerKey: n.node.PeerKey, Results: results}
				status, data := f.request(n.http, "", "POST", "/v1/nodes/self/reports", "", req)
				receipt := decode[protocol.ReportReceipt](t, status, data, 200)
				if !receipt.Accepted || receipt.AccessLeaseEpoch != n.NodeLeaseEpoch || !receipt.LeaseExpiresAt.After(receipt.ServerTime) {
					t.Fatal("heartbeat lost the verified lease")
				}
			}
			report()
			fetch(200)
			if tc.outcome == "cancelled" {
				if err := f.s.tx(func(tx *storeTx) error {
					op, err := get[queuedOperation](tx, "operation", op.ID)
					if err != nil {
						return err
					}
					return f.s.cancelOperation(tx, op, "authorization changed")
				}); err != nil {
					t.Fatal("could not cancel pending operation")
				}
			} else {
				report(protocol.OperationResult{OperationID: op.ID, State: "failed", Runtime: protocol.RuntimeState{ID: box.ID, State: tc.observed}})
			}
			report()
			saved, err := get[protocol.Operation](db, "operation", op.ID)
			if err != nil || saved.State != tc.outcome {
				t.Fatal("startup operation did not settle")
			}
			current, err := get[protocol.Sandbox](db, "sandbox", box.ID)
			if err != nil || current.Desired != "running" || current.Observed != tc.observed || current.Revision != box.Revision || current.Generation != box.Generation || current.AccessRevoked {
				t.Fatal("expected unchanged startup assignment")
			}
			fetch(403)
		})
	}
}

func TestStorageProfileTenantNames(t *testing.T) {
	f := tenantFixture(t, protocol.RegistrationClosed, protocol.QuotaSpec{MaxActiveVCPU: 20})
	other := addTenantProject(t, f, "files", true).ID
	const path = "/v1/storage-profiles"
	for _, name := range []string{"my-layerfs", strings.Repeat("a", 63)} {
		t.Run(name, func(t *testing.T) {
			var first string
			for _, project := range []string{"poc", other} {
				call := func(method, path string, body any, status int) []byte {
					t.Helper()
					return tenantCall(t, f, f.alice, project, method, path, body, status)
				}
				ref := protocol.NewID("local")
				call("POST", "/v1/storage-secrets", protocol.StorageSecret{ID: ref, Name: ref}, 201)
				spec := map[string]any{"name": name, "driver": "layerfs", "config": map[string]string{"store_name": "data"}, "secret_refs": map[string]string{"store_dsn": ref}}
				p := tenantJSON[protocol.StorageProfile](t, call("POST", path, spec, 201))
				if !protocol.ValidID(p.ID) || p.Project != project || p.Name != name || p.ID == first {
					t.Fatal("profile did not receive a distinct valid ID")
				}
				if project == "poc" {
					if p.ID != name {
						t.Fatal("unoccupied default ID changed")
					}
					first = p.ID
				} else {
					spec["id"] = first
					call("POST", path, spec, 404)
					delete(spec, "id")
					tenantCall(t, f, f.alice, "poc", "DELETE", path+"/"+first, nil, 200)
				}
				replay := tenantJSON[protocol.StorageProfile](t, call("POST", path, spec, 200))
				if replay.ID != p.ID {
					t.Fatal("retry allocated a second ID")
				}
				spec["config"] = map[string]string{"store_name": "different"}
				call("POST", path, spec, 409)
			}
		})
	}
}
