package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

const storageEnvelopeKind = "storage-credential-v1"

// Envelopes live outside inventory objects. Always reconstruct the binding
// from the authorized lookup, never from identifiers inside the envelope.
type storageEnvelope struct {
	WrappedDEK string `json:"wrapped_dek"`
	Ciphertext []byte `json:"ciphertext"`
	AutoOwned  bool   `json:"auto_owned"`
}

func (s *Server) storageKEK() *snapshot.KEKRing {
	if m, ok := s.snapshots.(*snapshotManagerImpl); ok && m.kek != nil && m.kek.ActiveKeyID() != "" {
		return m.kek
	}
	return nil
}

func storageAAD(secret protocol.StorageSecret) []byte {
	aad, _ := json.Marshal([]string{storageEnvelopeKind, secret.Project, secret.ID, secret.Driver, secret.KEKID})
	return aad
}

func invalidCredentials() error {
	return fail(400, "invalid_credentials", "provide the driver credential fields only, with all required values")
}
func noStorageKEK() error {
	return fail(503, "kek_not_configured", "managed storage requires an active control key")
}
func storageDenied() error {
	return fail(403, "storage_credentials_denied", "storage credentials are unavailable for this assignment")
}

func (s *Server) sealStorageSecret(secret *protocol.StorageSecret, raw json.RawMessage, auto bool) (storageEnvelope, error) {
	var env storageEnvelope
	var values map[string]string
	if json.Unmarshal(raw, &values) != nil {
		return env, invalidCredentials()
	}
	defer clear(values)
	keys, err := protocol.CheckStorageCredentials(secret.Driver, values)
	if err != nil {
		return env, invalidCredentials()
	}
	ring := s.storageKEK()
	if ring == nil {
		return env, noStorageKEK()
	}
	now := s.now().UTC()
	info := &protocol.StorageCredentialInfo{KEKID: ring.ActiveKeyID(), HasCredentials: true, FieldKeys: keys, CreatedAt: now, UpdatedAt: now}
	if secret.StorageCredentialInfo != nil {
		if !slices.Equal(secret.FieldKeys, keys) {
			return env, fail(400, "credential_fields_changed", "rotation must replace the same credential fields")
		}
		info.CreatedAt = secret.CreatedAt
	}
	secret.StorageCredentialInfo = info
	secret.CredentialMode = protocol.StorageManaged
	key, err := snapshot.GenerateDEK()
	if err != nil {
		return env, err
	}
	defer clear(key)
	box, err := profileCipher(key)
	if err != nil {
		return env, err
	}
	aad := storageAAD(*secret)
	env.WrappedDEK, err = ring.WrapDEKBundle(secret.Project, string(aad), snapshot.DEKBundle{Primary: key})
	if err != nil {
		return env, err
	}
	// Canonicalize before sealing so duplicate or ignored input cannot be
	// replayed to the node as extra credential data.
	plain, err := json.Marshal(values)
	if err != nil {
		return env, invalidCredentials()
	}
	defer clear(plain)
	env.Ciphertext = box.Seal(nil, nil, plain, aad)
	env.AutoOwned = auto
	return env, nil
}

func (env storageEnvelope) open(ring *snapshot.KEKRing, secret protocol.StorageSecret) ([]byte, error) {
	if ring == nil || secret.StorageCredentialInfo == nil || !secret.HasCredentials || secret.CredentialMode != protocol.StorageManaged {
		return nil, storageDenied()
	}
	aad := storageAAD(secret)
	bundle, err := ring.UnwrapDEKBundle(secret.Project, string(aad), env.WrappedDEK)
	if err != nil {
		return nil, storageDenied()
	}
	defer clear(bundle.Primary)
	box, err := profileCipher(bundle.Primary)
	if err != nil {
		return nil, storageDenied()
	}
	raw, err := box.Open(nil, nil, env.Ciphertext, aad)
	if err != nil {
		return nil, storageDenied()
	}
	return raw, nil
}

func storeManagedSecret(tx *storeTx, secret protocol.StorageSecret, env storageEnvelope) error {
	if err := put(tx, "storage-secret", secret.ID, secret); err != nil {
		return err
	}
	return put(tx, storageEnvelopeKind, secret.ID, env)
}

func (s *Server) storageSecretItem(w http.ResponseWriter, r *http.Request, a actor, id string) error {
	if !protocol.ValidID(id) {
		return fail(404, "not_found", "storage secret not found")
	}
	secret, err := get[protocol.StorageSecret](s.store.db, "storage-secret", id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (secret.Project != a.project || secret.ID != id) {
		return fail(404, "not_found", "storage secret not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	if r.Method == http.MethodGet {
		write(w, 200, publicStorageSecret(secret))
		return nil
	}
	if r.Method != http.MethodPut {
		return fail(405, "method", "unsupported method")
	}
	if err := requireOwner(a); err != nil {
		return err
	}
	if secret.CredentialMode != protocol.StorageManaged || secret.StorageCredentialInfo == nil {
		return fail(409, "node_local", "rotate node-local secrets on the node")
	}
	var req struct {
		Credentials json.RawMessage `json:"credentials"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	defer clear(req.Credentials)
	err = s.tx(func(tx *storeTx) error {
		old, err := get[storageEnvelope](tx, storageEnvelopeKind, id)
		if err != nil {
			return databaseUnavailable()
		}
		env, err := s.sealStorageSecret(&secret, req.Credentials, old.AutoOwned)
		if err != nil {
			return err
		}
		if err = storeManagedSecret(tx, secret, env); err != nil {
			return err
		}
		profiles, err := list[protocol.StorageProfile](tx, "storage")
		if err != nil {
			return err
		}
		for _, p := range profiles {
			if p.Project == a.project && p.SecretID == id && p.CredentialMode == protocol.StorageManaged {
				p.StorageCredentialInfo = secret.StorageCredentialInfo
				if err := put(tx, "storage", p.ID, p); err != nil {
					return err
				}
			}
		}
		return s.audit(tx, a.subject, "storage-secret.rotate", id)
	})
	if err != nil {
		return err
	}
	write(w, 200, secret)
	return nil
}

// Called after deleting the profile, inside the same transaction. Shared
// auto-owned credentials survive until the last referencing profile is gone.
func releaseStorageSecret(tx *storeTx, p protocol.StorageProfile) error {
	if p.CredentialMode != protocol.StorageManaged {
		return nil
	}
	env, err := get[storageEnvelope](tx, storageEnvelopeKind, p.SecretID)
	if err != nil || !env.AutoOwned {
		return err
	}
	secret, err := get[protocol.StorageSecret](tx, "storage-secret", p.SecretID)
	if err != nil || secret.Project != p.Project || secret.ID != p.SecretID || secret.Driver != p.Driver {
		return databaseUnavailable()
	}
	profiles, err := list[protocol.StorageProfile](tx, "storage")
	if err != nil {
		return err
	}
	for _, other := range profiles {
		if other.SecretID == p.SecretID {
			return nil
		}
	}
	_, err = tx.Exec("DELETE FROM objects WHERE id=$1 AND kind IN ($2,$3)", p.SecretID, "storage-secret", storageEnvelopeKind)
	return err
}

func (s *Server) controlledStorageNode(n protocol.Node, project string) bool {
	// Existing paired nodes have no tier tag. Only project-owned compute
	// identities qualify. A new or unrecognized trust tag denies delivery.
	return !n.Revoked && n.OwnerKind == "project" && n.Owner == project && n.Project == project &&
		(n.TrustTier == "" || n.TrustTier == "s1" || n.TrustTier == "s2") &&
		(n.Role == "" || n.Role == protocol.NodeRoleCompute) && !(creatorPolicy{s}).managed(n)
}

func (s *Server) validateStoragePlacement(q querier, b *protocol.Sandbox) error {
	// Repeat the exclusivity check inside reserveRun, before admitVolume
	// can grant a writer epoch, including deferred or replayed starts.
	if b.LeaseEvidence() && !b.ExclusiveWorkDisk() {
		return fail(400, "invalid_work_disk_policy", "leased sandboxes require an exclusive local work disk")
	}
	for _, m := range b.Mounts {
		p, err := get[protocol.StorageProfile](q, "storage", m.Dataset)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err != nil || p.ID != m.Dataset || s.projectOf(p.Project) != b.Project {
			return fail(400, "invalid_mount", "unknown storage profile")
		}
		if p.Driver == protocol.StorageDriverNervaFS || m.Driver == protocol.StorageDriverNervaFS {
			return previewDriver()
		}
		if m.Driver != "" && m.Driver != p.Driver {
			return fail(400, "invalid_mount", "mount driver does not match the storage profile")
		}
		if p.CredentialMode != protocol.StorageManaged {
			continue
		}
		// Default only new managed assignments. Historical node-local
		// requests and idempotency digests retain their original shape.
		if b.SecurityTier == "" && b.Observed == "provisioning" {
			b.SecurityTier = "s1"
		}
		n, err := get[protocol.Node](q, "node", b.NodeID)
		if err != nil || n.ID != b.NodeID || !s.controlledStorageNode(n, b.Project) || (b.SecurityTier != "s1" && b.SecurityTier != "s2") {
			return fail(403, "managed_storage_requires_trusted_node", "managed storage requires an S1 or S2 sandbox on a project-controlled node")
		}
		if s.storageKEK() == nil {
			return noStorageKEK()
		}
	}
	return nil
}

func (s *Server) nodeStorageCredentials(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.StorageCredentialRequest
	if err := read(r, &req); err != nil {
		return err
	}
	if projects := r.Header.Values("X-HBX-Project"); len(projects) > 1 || len(projects) == 1 && projects[0] != a.project {
		return storageDenied()
	}
	if a.node == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != req.NodeID ||
		req.NodeID != a.node.ID || req.Project != a.project || !s.controlledStorageNode(*a.node, a.project) ||
		!protocol.ValidID(req.ProfileID) || !protocol.ValidID(req.SecretID) || !protocol.ValidID(req.SandboxID) || req.Generation < 1 {
		return storageDenied()
	}
	instance, epoch := leaseRequestProof(r)
	lease, err := s.checkNodeLease(*a.node, instance, epoch)
	if err != nil || s.nodeAdmissionReady(*a.node) != nil {
		return storageDenied()
	}
	db := s.store.db
	b, err := get[protocol.Sandbox](db, "sandbox", req.SandboxID)
	if err != nil || b.LeaseEvidence() || b.ID != req.SandboxID || b.Generation != req.Generation || b.NodeID != req.NodeID || b.Project != a.project || b.AccessRevoked ||
		(b.SecurityTier != "s1" && b.SecurityTier != "s2") || b.Desired != "running" ||
		(b.Observed != "running" && b.Observed != "provisioning" && b.Observed != "starting") {
		return storageDenied()
	}
	if b.Observed != "running" {
		revs, err := loadActiveStartupRevisions(db, req.NodeID, map[string]struct{}{b.ID: {}})
		if rev, ok := revs[b.ID]; err != nil || !ok || rev != b.Revision {
			return storageDenied()
		}
	}
	p, err := get[protocol.StorageProfile](db, "storage", req.ProfileID)
	if err != nil || p.ID != req.ProfileID || p.Project != b.Project || p.SecretID != req.SecretID || p.CredentialMode != protocol.StorageManaged || protocol.ValidateStorageProfile(p) != nil {
		return storageDenied()
	}
	if !slices.ContainsFunc(b.Mounts, func(m protocol.Mount) bool {
		return m.Dataset == p.ID && (m.Driver == "" || m.Driver == p.Driver) && protocol.ValidateStorageMountTarget(m.Target) == nil
	}) {
		return storageDenied()
	}
	secret, err := get[protocol.StorageSecret](db, "storage-secret", p.SecretID)
	if err != nil || secret.ID != p.SecretID || secret.Project != p.Project || secret.Driver != p.Driver || secret.StorageCredentialInfo == nil || !slices.Equal(secret.FieldKeys, p.FieldKeys) {
		return storageDenied()
	}
	env, err := get[storageEnvelope](db, storageEnvelopeKind, p.SecretID)
	if err != nil {
		return storageDenied()
	}
	raw, err := env.open(s.storageKEK(), secret)
	if err != nil {
		return storageDenied()
	}
	defer clear(raw)
	if !s.now().Before(lease.ExpiresAt) {
		return storageDenied()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
	return nil
}
