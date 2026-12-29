package control

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// validateStorageSecretRefs fails closed for missing and cross-project
// references. Secret values remain node-local; these records carry ownership
// metadata only.
func (s *Server) validateStorageSecretRefs(p protocol.StorageProfile, a actor) error {
	for _, ref := range p.SecretRefs() {
		secret, err := get[protocol.StorageSecret](s.store.db, "storage-secret", ref)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err != nil || secret.Project != p.Project || !s.inProject(a, secret.Project) {
			return fail(400, "invalid_secret_ref", "storage secret reference is unavailable")
		}
	}
	return nil
}

func (s *Server) storageProfileItem(w http.ResponseWriter, r *http.Request, a actor, id string) error {
	if !protocol.ValidID(id) {
		return fail(404, "not_found", "storage profile not found")
	}
	p, err := get[protocol.StorageProfile](s.store.db, "storage", id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !s.inProject(a, p.Project)) {
		return fail(404, "not_found", "storage profile not found")
	}
	if err != nil {
		return databaseUnavailable()
	}
	switch r.Method {
	case http.MethodGet:
		write(w, 200, publicStorageProfile(p))
		return nil
	case http.MethodDelete:
		if err := requireOwner(a); err != nil {
			return err
		}
		sandboxes, err := list[protocol.Sandbox](s.store.db, "sandbox")
		if err != nil {
			return err
		}
		operations, err := list[protocol.Operation](s.store.db, "operation")
		if err != nil {
			return databaseUnavailable()
		}
		outstanding := map[string]bool{}
		for _, op := range operations {
			if operationOutstanding(op.State) {
				outstanding[op.SandboxID] = true
			}
		}
		for _, box := range sandboxes {
			if box.Observed == "deleted" && !outstanding[box.ID] {
				continue
			}
			for _, mount := range box.Mounts {
				if mount.Dataset == id {
					return fail(409, "profile_in_use", "storage profile is still referenced by a sandbox or operation")
				}
			}
		}
		if err := s.tx(func(tx *storeTx) error {
			if _, err := tx.Exec("DELETE FROM objects WHERE kind=$1 AND id=$2", "storage", id); err != nil {
				return err
			}
			return s.audit(tx, a.subject, "storage.delete", id)
		}); err != nil {
			return err
		}
		write(w, 200, map[string]string{"id": id, "state": "deleted"})
		return nil
	default:
		return fail(405, "method", "unsupported method")
	}
}

func (s *Server) storageSecrets(w http.ResponseWriter, r *http.Request, a actor) error {
	switch r.Method {
	case http.MethodGet:
		secrets, err := list[protocol.StorageSecret](s.store.db, "storage-secret")
		if err != nil {
			return err
		}
		out := []protocol.StorageSecret{}
		for _, secret := range secrets {
			if a.projects[secret.Project] {
				out = append(out, secret)
			}
		}
		write(w, 200, out)
		return nil
	case http.MethodPost:
		if err := requireOwner(a); err != nil {
			return err
		}
		var secret protocol.StorageSecret
		if err := read(r, &secret); err != nil {
			return err
		}
		if !protocol.ValidID(secret.ID) || !protocol.ValidID(secret.Name) || (secret.Project != "" && secret.Project != a.project) {
			return fail(400, "invalid_request", "valid storage secret ID and name required")
		}
		secret.Project = a.project
		if old, err := get[protocol.StorageSecret](s.store.db, "storage-secret", secret.ID); err == nil {
			if old != secret {
				return fail(409, "immutable_secret", "storage secret ID is unavailable")
			}
			write(w, 200, old)
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if err := s.tx(func(tx *storeTx) error {
			if err := put(tx, "storage-secret", secret.ID, secret); err != nil {
				return err
			}
			return s.audit(tx, a.subject, "storage-secret.register", secret.ID)
		}); err != nil {
			return err
		}
		write(w, 201, secret)
		return nil
	default:
		return fail(405, "method", "unsupported method")
	}
}

func storageProfileID(path string) (string, bool) {
	relative, ok := strings.CutPrefix(path, "/v1/storage-profiles/")
	return relative, ok && relative != "" && !strings.Contains(relative, "/")
}
