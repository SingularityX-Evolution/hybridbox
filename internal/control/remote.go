package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// The journal is committed before contacting the provider. Its operation ID is
// also the immutable upstream idempotency key, including after a lost response.
type remoteJournal struct {
	SupersededBy      string    `json:"superseded_by,omitempty"`
	ProviderUpdatedAt time.Time `json:"provider_updated_at,omitempty"`
	protocol.RemoteOperation
	Actor       string                        `json:"actor"`
	RequestHash string                        `json:"request_hash"`
	Create      *protocol.RemoteCreateRequest `json:"create,omitempty"`
}

type remoteWork func() (any, int, error)

// RemoteProvider must be concurrency safe. Its identity is immutable. Origin
// and Fingerprint are persisted and must never contain credentials.
type RemoteProvider interface {
	Name() string
	Origin() string
	Fingerprint() string
	Templates(context.Context) ([]ProviderTemplate, error)
	Create(context.Context, ProviderCreateRequest, string) (ProviderOperation, error)
	GetMachine(context.Context, string) (ProviderMachine, error)
	Action(context.Context, string, string, string) (ProviderOperation, error)
	GetOperation(context.Context, string) (ProviderOperation, error)
	Exec(context.Context, string, ProviderExecRequest) (ProviderExecResult, error)
	Close()
}

// Snapshot plugin-supplied values once. Validation, journal writes and error
// messages must all use the same identity that was bound at startup.
type remoteSnapshot struct {
	RemoteProvider
	name, origin, fingerprint string
}

func (p *remoteSnapshot) Name() string        { return p.name }
func (p *remoteSnapshot) Origin() string      { return p.origin }
func (p *remoteSnapshot) Fingerprint() string { return p.fingerprint }

func snapshotRemoteProvider(p RemoteProvider) (*remoteSnapshot, error) {
	if cached, ok := p.(*remoteSnapshot); ok {
		return cached, nil
	}
	snapshot := &remoteSnapshot{RemoteProvider: p, name: p.Name(), origin: p.Origin(), fingerprint: p.Fingerprint()}
	u, err := url.Parse(snapshot.origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(snapshot.origin, "#") ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, errors.New("invalid remote provider origin")
	}
	if !protocol.ValidID(snapshot.name) || snapshot.fingerprint == "" || !utf8.ValidString(snapshot.fingerprint) {
		return nil, errors.New("invalid remote provider identity")
	}
	return snapshot, nil
}

// Each server (including recovery) owns a fresh provider from its factory.
type RemoteProviderFactory func(Config) (RemoteProvider, error)

var builtinRemoteFactories = map[string]RemoteProviderFactory{}

func configuredRemote(cfg Config) (RemoteProvider, error) {
	name := cfg.RemoteProvider
	if name == "" {
		return nil, nil
	}
	factory := builtinRemoteFactories[name]
	if factory == nil {
		factory = cfg.RemoteFactories[name]
	}
	if factory == nil || !protocol.ValidID(name) {
		return nil, errors.New("unsupported remote provider")
	}
	p, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("remote factory returned no provider")
	}
	snapshot, err := snapshotRemoteProvider(p)
	if err != nil {
		p.Close()
		return nil, err
	}
	if snapshot.name != name {
		p.Close()
		return nil, errors.New("invalid remote provider name")
	}
	return snapshot, nil
}

// A replay must go to the same provider identity, even across a restart. No
// credential values are stored. Deliberate key rotation needs verified rebinding
// to the same provider account once an intent exists. Empty setup state can be
// rebound so an incorrect initial credential does not prevent startup forever.
func bindRemoteProvider(st *store, provider RemoteProvider) error {
	if provider == nil {
		return nil
	}
	snapshot, err := snapshotRemoteProvider(provider)
	if err != nil {
		return err
	}
	identity, err := json.Marshal([]string{snapshot.name, snapshot.origin, snapshot.fingerprint})
	if err != nil {
		return err
	}
	value := string(identity)
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRow("SELECT value FROM settings WHERE key='remote_provider_identity'").Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.Exec("INSERT INTO settings(key,value) VALUES('remote_provider_identity',$1)", value)
	} else if err != nil {
		return err
	} else if existing != value {
		var records int
		if err = tx.QueryRow("SELECT COUNT(*) FROM objects WHERE kind IN ('remote-sandbox','remote-operation')").Scan(&records); err != nil {
			return err
		}
		if records != 0 {
			return errors.New("remote provider identity changed; verified same-account rebinding is required before changing the endpoint or API key")
		}
		_, err = tx.Exec("UPDATE settings SET value=$1 WHERE key='remote_provider_identity'", value)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Network calls never hold the controller mutex. Preparation and persistence
// use the same lock as local control mutations, so remote exec cannot stall
// node reports, revocations or catalog reads.
func (s *Server) serveRemote(w http.ResponseWriter, r *http.Request, a actor, requestedProject string) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if err := s.mu.LockContext(ctx); err != nil {
		writeError(w, databaseUnavailable())
		return
	}
	var work remoteWork
	err := s.authorizeIdentity(r, &a, requestedProject)
	if err == nil && a.node != nil {
		err = fail(403, "forbidden", "remote endpoints require user identity")
	}
	if err == nil && s.remote == nil {
		err = fail(503, "remote_unavailable", "remote provider is not configured")
	}
	if err == nil {
		work, err = s.prepareRemote(r, a)
	}
	s.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	value, status, err := work()
	// Persist results even if an actor was revoked during the provider call,
	// but do not disclose the result to a now unauthorized identity.
	s.mu.Lock()
	authErr := s.authorizeIdentity(r, &a, a.project)
	s.mu.Unlock()
	if authErr != nil {
		err = authErr
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if op, ok := value.(protocol.RemoteOperation); ok && status == http.StatusAccepted {
		w.Header().Set("Location", "/v1/remote/operations/"+op.ID)
	}
	write(w, status, value)
}

func remoteValue(value any, status int) remoteWork {
	return func() (any, int, error) { return value, status, nil }
}

// prepareRemote is called with s.mu held. Returned work runs without it.
func (s *Server) prepareRemote(r *http.Request, a actor) (remoteWork, error) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/remote/")
	if path == "templates" && r.Method == http.MethodGet {
		return func() (any, int, error) {
			v, err := s.remote.Templates(r.Context())
			return v, 200, s.remoteAPIError(err)
		}, nil
	}
	if path == "sandboxes" {
		switch r.Method {
		case http.MethodGet:
			all, err := list[protocol.RemoteSandbox](s.store.db, "remote-sandbox")
			if err != nil {
				return nil, databaseUnavailable()
			}
			out := []protocol.RemoteSandbox{}
			for _, b := range all {
				if s.inProject(a, b.Project) && canRead(a, b.Owner) {
					out = append(out, b)
				}
			}
			return remoteValue(out, 200), nil
		case http.MethodPost:
			return s.prepareRemoteCreate(r, a)
		}
	}
	parts := strings.Split(path, "/")
	if len(parts) == 2 && parts[0] == "operations" && r.Method == http.MethodGet && protocol.ValidID(parts[1]) {
		j, err := get[remoteJournal](s.store.db, "remote-operation", parts[1])
		if err != nil {
			return nil, remoteLookupError(err)
		}
		if _, err = s.remoteSandbox(a, j.SandboxID, false); err != nil {
			return nil, err
		}
		if remoteTerminal(j.State) || j.ProviderOperationID == "" {
			if j.SupersededBy == "" && !remoteTerminal(j.State) && !s.remoteInFlight[j.ID] {
				j.State, j.Error = "unknown", "Retry the original request with the same Idempotency-Key"
			}
			return remoteValue(j.RemoteOperation, 200), nil
		}
		return func() (any, int, error) {
			op, err := s.remote.GetOperation(r.Context(), j.ProviderOperationID)
			if err != nil {
				return nil, 0, s.remoteAPIError(err)
			}
			v, err := s.saveRemoteResult(j.ID, op, nil, false)
			return v, 200, err
		}, nil
	}
	if (len(parts) != 2 && len(parts) != 3) || parts[0] != "sandboxes" || !protocol.ValidID(parts[1]) {
		return nil, fail(404, "not_found", "remote endpoint not found")
	}
	b, err := s.remoteSandbox(a, parts[1], r.Method != http.MethodGet)
	if err != nil {
		return nil, err
	}
	if len(parts) == 2 && r.Method == http.MethodGet {
		if b.MachineID == "" || b.State == "deleted" {
			return remoteValue(b, 200), nil
		}
		return func() (any, int, error) {
			machine, err := s.remote.GetMachine(r.Context(), b.MachineID)
			if err != nil {
				return nil, 0, s.remoteAPIError(err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			current, err := get[protocol.RemoteSandbox](s.store.db, "remote-sandbox", b.ID)
			if err != nil {
				return nil, 0, databaseUnavailable()
			}
			if current.LastOperationID == b.LastOperationID && current.UpdatedAt.Equal(b.UpdatedAt) && current.State != "deleted" {
				applyRemoteMachine(&current, machine, s.now())
				err = s.tx(func(tx *storeTx) error { return put(tx, "remote-sandbox", current.ID, current) })
			}
			return current, 200, err
		}, nil
	}
	if len(parts) == 3 && r.Method == http.MethodPost {
		switch parts[2] {
		case "actions":
			return s.prepareRemoteAction(r, a, b)
		case "exec":
			return s.prepareRemoteExec(r, a, b)
		}
	}
	return nil, fail(404, "not_found", "remote endpoint not found")
}

func remoteLookupError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fail(404, "not_found", "remote resource not found")
	}
	return databaseUnavailable()
}

func (s *Server) remoteSandbox(a actor, id string, write bool) (protocol.RemoteSandbox, error) {
	b, err := get[protocol.RemoteSandbox](s.store.db, "remote-sandbox", id)
	if err != nil {
		return b, remoteLookupError(err)
	}
	if !s.inProject(a, b.Project) || !canRead(a, b.Owner) {
		return b, fail(404, "not_found", "remote sandbox not found")
	}
	if write && !canWrite(a, b.Owner) {
		return b, fail(403, "forbidden", "write role required")
	}
	return b, nil
}

func (s *Server) remoteOwnerActive(b protocol.RemoteSandbox) error {
	role, err := s.tenant.MemberRole(s.store.db, s.projectOf(b.Project), b.Owner)
	if err != nil {
		return err
	}
	if role == "" {
		return fail(403, "access_revoked", "sandbox owner access is revoked; only stop, suspend or delete is permitted")
	}
	return nil
}

func remoteTerminal(state string) bool { return state == "succeeded" || state == "failed" }

func (s *Server) remoteIdempotency(r *http.Request, a actor, scope string, request any) (string, string, *remoteJournal, error) {
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n") {
		return "", "", nil, fail(400, "invalid_request", "Idempotency-Key of 8–128 characters required")
	}
	if a.project != s.cfg.Project {
		scope += "/" + a.project
	}
	identity, _ := json.Marshal([]string{a.subject, scope, key})
	ref := hash(string(identity))
	raw, _ := json.Marshal(request)
	digest := hash(string(raw))
	var opID string
	opID, err := get[string](s.store.db, "remote-idempotency", ref)
	if errors.Is(err, sql.ErrNoRows) {
		return ref, digest, nil, nil
	}
	if err != nil {
		return "", "", nil, databaseUnavailable()
	}
	j, err := get[remoteJournal](s.store.db, "remote-operation", opID)
	if err != nil {
		return "", "", nil, databaseUnavailable()
	}
	if _, err := s.remoteSandbox(a, j.SandboxID, true); err != nil {
		return "", "", nil, err
	}
	if j.Actor != a.subject || j.RequestHash != digest {
		return "", "", nil, fail(409, "idempotency_conflict", "key was used for a different remote request")
	}
	return ref, digest, &j, nil
}

func (s *Server) prepareRemoteCreate(r *http.Request, a actor) (remoteWork, error) {
	if a.role == "viewer" {
		return nil, fail(403, "forbidden", "write role required")
	}
	var req protocol.RemoteCreateRequest
	if err := read(r, &req); err != nil {
		return nil, err
	}
	ref, digest, old, err := s.remoteIdempotency(r, a, "remote-create", req)
	if err != nil {
		return nil, err
	}
	if old != nil {
		return s.dispatchRemote(r, *old, false)
	}
	if !protocol.ValidID(req.Name) || req.TemplateID == "" || len(req.TemplateID) > 128 || strings.ContainsAny(req.TemplateID, "/\\?#\x00\r\n") ||
		req.VCPU < 0 || req.MemoryMiB < 0 || (req.AutoSuspendAfterSeconds != nil && (*req.AutoSuspendAfterSeconds < 0 || *req.AutoSuspendAfterSeconds > 86400)) {
		return nil, fail(400, "invalid_request", "valid name, template and nonnegative resources are required")
	}
	all, err := list[protocol.RemoteSandbox](s.store.db, "remote-sandbox")
	if err != nil {
		return nil, databaseUnavailable()
	}
	for _, b := range all {
		if s.inProject(a, b.Project) && b.Owner == a.subject && b.Name == req.Name && b.State != "deleted" && b.State != "failed" {
			return nil, fail(409, "name_conflict", "remote sandbox name already exists")
		}
	}
	b := protocol.RemoteSandbox{ID: protocol.NewID("remote"), Name: req.Name, Project: a.project,
		Owner: a.subject, Provider: s.remote.Name(), TemplateID: req.TemplateID, State: "provisioning", UpdatedAt: s.now()}
	j := remoteJournal{RemoteOperation: protocol.RemoteOperation{ID: protocol.NewID("rop"), SandboxID: b.ID,
		Action: "create", State: "pending", CreatedAt: s.now(), UpdatedAt: s.now()}, Actor: a.subject, RequestHash: digest, Create: &req}
	b.LastOperationID = j.ID
	if err := s.persistRemoteIntent(ref, b, j, nil); err != nil {
		return nil, err
	}
	return s.dispatchRemote(r, j, true)
}

func (s *Server) prepareRemoteAction(r *http.Request, a actor, b protocol.RemoteSandbox) (remoteWork, error) {
	var req protocol.RemoteActionRequest
	if err := read(r, &req); err != nil {
		return nil, err
	}
	switch req.Action {
	case "start", "resume":
		if err := s.remoteOwnerActive(b); err != nil {
			return nil, err
		}
	case "stop", "suspend":
	case "delete":
		if req.ConfirmDelete != b.ID {
			return nil, fail(400, "delete_confirmation_required", "confirm_delete must be the local sandbox ID; deletion removes all provider disks")
		}
	default:
		return nil, fail(400, "invalid_action", "supported remote actions: start, stop, suspend, resume, delete")
	}
	ref, digest, old, err := s.remoteIdempotency(r, a, "remote-action/"+b.ID, req)
	if err != nil {
		return nil, err
	}
	if old != nil {
		return s.dispatchRemote(r, *old, false)
	}
	if b.MachineID == "" || b.State == "deleted" {
		return nil, fail(409, "invalid_state", "remote machine is unavailable")
	}
	previous, err := s.outstandingRemote(b)
	if err != nil {
		return nil, err
	}
	if previous != nil {
		if err := s.allowRemoteCleanup(a, b, *previous, req.Action); err != nil {
			return nil, err
		}
		return s.reconcileBeforeCleanup(r, a, b, req), nil
	}
	return s.startRemoteAction(r, a, b, req, ref, digest, nil)
}

func (s *Server) startRemoteAction(r *http.Request, a actor, b protocol.RemoteSandbox, req protocol.RemoteActionRequest, ref, digest string, previous *remoteJournal) (remoteWork, error) {
	j := remoteJournal{RemoteOperation: protocol.RemoteOperation{ID: protocol.NewID("rop"), SandboxID: b.ID,
		Action: req.Action, State: "pending", CreatedAt: s.now(), UpdatedAt: s.now()}, Actor: a.subject, RequestHash: digest}
	b.LastOperationID, b.Ready, b.UpdatedAt = j.ID, false, s.now()
	if err := s.persistRemoteIntent(ref, b, j, previous); err != nil {
		return nil, err
	}
	return s.dispatchRemote(r, j, true)
}

func remotePending() error {
	return fail(409, "operation_pending", "read or reconcile the outstanding remote operation first")
}

func (s *Server) outstandingRemote(b protocol.RemoteSandbox) (*remoteJournal, error) {
	if b.LastOperationID == "" {
		return nil, nil
	}
	j, err := get[remoteJournal](s.store.db, "remote-operation", b.LastOperationID)
	if err != nil || j.ID != b.LastOperationID || j.SandboxID != b.ID || j.SupersededBy != "" {
		return nil, databaseUnavailable()
	}
	if remoteTerminal(j.State) {
		return nil, nil
	}
	return &j, nil
}

func (s *Server) remoteIdle(b protocol.RemoteSandbox) error {
	j, err := s.outstandingRemote(b)
	if err != nil {
		return err
	}
	if j != nil {
		return remotePending()
	}
	return nil
}

// Only a project owner cleaning up a former member's known machine may
// supersede an unacknowledged transition. A known provider operation must
// be polled to completion. Never repeat a create or an uncertain delete.
func (s *Server) allowRemoteCleanup(a actor, b protocol.RemoteSandbox, j remoteJournal, action string) error {
	if a.role != "owner" || a.node != nil || (action != "stop" && action != "delete") ||
		b.MachineID == "" || b.State == "deleted" || j.ProviderOperationID != "" ||
		s.remoteInFlight[j.ID] || (j.State != "unknown" && j.State != "pending") {
		return remotePending()
	}
	switch j.Action {
	case "start", "resume", "suspend", "stop":
	default:
		return remotePending()
	}
	if j.Actor == a.subject && j.Action == action {
		return remotePending()
	}
	role, err := s.tenant.MemberRole(s.store.db, s.projectOf(b.Project), b.Owner)
	if err != nil {
		return err
	}
	if role != "" {
		return remotePending()
	}
	return nil
}

// A GET cannot prove the fate of a lost response. Preserve that uncertainty,
// fence replays of the old key, and audit the explicit new cleanup instead.
func (s *Server) reconcileBeforeCleanup(r *http.Request, a actor, b protocol.RemoteSandbox, req protocol.RemoteActionRequest) remoteWork {
	return func() (any, int, error) {
		m, err := s.remote.GetMachine(r.Context(), b.MachineID)
		if err != nil {
			return nil, 0, s.remoteAPIError(err)
		}
		if m.OperationID != "" || (m.DesiredState != "" && m.DesiredState != m.State) ||
			(m.State != "running" && m.State != "suspended" && m.State != "stopped") ||
			(m.Metadata["hybridbox_id"] != "" && m.Metadata["hybridbox_id"] != b.ID) {
			return nil, 0, remotePending()
		}
		if err = s.mu.LockContext(r.Context()); err != nil {
			return nil, 0, databaseUnavailable()
		}
		work, err := s.prepareCleanupAfterRead(r, a, b, req, m)
		s.mu.Unlock()
		if err != nil {
			return nil, 0, err
		}
		return work()
	}
}

// Recheck the authority, idempotency and journal pointer after network I/O.
func (s *Server) prepareCleanupAfterRead(r *http.Request, a actor, b protocol.RemoteSandbox, req protocol.RemoteActionRequest, m ProviderMachine) (remoteWork, error) {
	if err := s.authorizeIdentity(r, &a, a.project); err != nil {
		return nil, err
	}
	current, err := s.remoteSandbox(a, b.ID, true)
	if err != nil {
		return nil, err
	}
	ref, digest, old, err := s.remoteIdempotency(r, a, "remote-action/"+b.ID, req)
	if err != nil {
		return nil, err
	}
	if old != nil {
		return remoteValue(old.RemoteOperation, 202), nil
	}
	if current.MachineID != m.ID || current.Owner != b.Owner || current.LastOperationID != b.LastOperationID || !current.UpdatedAt.Equal(b.UpdatedAt) {
		return nil, remotePending()
	}
	prev, err := s.outstandingRemote(current)
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, remotePending()
	}
	if err = s.allowRemoteCleanup(a, current, *prev, req.Action); err != nil {
		return nil, err
	}
	applyRemoteMachine(&current, m, s.now())
	return s.startRemoteAction(r, a, current, req, ref, digest, prev)
}

func (s *Server) persistRemoteIntent(ref string, b protocol.RemoteSandbox, j remoteJournal, previous *remoteJournal) error {
	return s.tx(func(tx *storeTx) error {
		if previous != nil {
			previous.State = "unknown"
			previous.SupersededBy = j.ID
			previous.Error = "Outcome unknown; superseded by administrator cleanup " + j.ID
			previous.UpdatedAt = s.now()
			if err := put(tx, "remote-operation", previous.ID, previous); err != nil {
				return err
			}
			if err := s.audit(tx, j.Actor, "remote.supersede", previous.ID+":"+j.ID); err != nil {
				return err
			}
		}
		if err := put(tx, "remote-sandbox", b.ID, b); err != nil {
			return err
		}
		if err := put(tx, "remote-operation", j.ID, j); err != nil {
			return err
		}
		if err := put(tx, "remote-idempotency", ref, j.ID); err != nil {
			return err
		}
		return s.audit(tx, j.Actor, "remote."+j.Action, b.ID)
	})
}

// Called under the lock. Concurrent identical submissions return the persisted
// intent; only an explicit same-key retry may recover an uncertain submission.
// firstSubmission is true only immediately after persisting a new intent. An
// existing journal may already have dispatched, even if still pending after a
// crash, so a rejection of its replay cannot prove the original request failed.
func (s *Server) dispatchRemote(r *http.Request, j remoteJournal, firstSubmission bool) (remoteWork, error) {
	if j.SupersededBy != "" || remoteTerminal(j.State) || j.ProviderOperationID != "" || s.remoteInFlight[j.ID] {
		return remoteValue(j.RemoteOperation, 202), nil
	}
	// Upstream only retains keys for seven days. Fail closed before that window
	// expires, rather than risking a duplicate machine on an old recovery.
	if s.now().Sub(j.CreatedAt) >= 6*24*time.Hour {
		return nil, fail(409, "reconciliation_required", "remote request is too old to replay safely; reconcile it with the provider")
	}
	b, err := get[protocol.RemoteSandbox](s.store.db, "remote-sandbox", j.SandboxID)
	if err != nil {
		return nil, databaseUnavailable()
	}
	if j.Action == "create" || j.Action == "start" || j.Action == "resume" {
		if err := s.remoteOwnerActive(b); err != nil {
			return nil, err
		}
	}
	s.remoteInFlight[j.ID] = true
	return func() (any, int, error) {
		defer func() {
			s.mu.Lock()
			delete(s.remoteInFlight, j.ID)
			s.mu.Unlock()
		}()
		var op ProviderOperation
		var err error
		if j.Action == "create" {
			req := j.Create
			if req == nil {
				return nil, 0, databaseUnavailable()
			}
			op, err = s.remote.Create(r.Context(), ProviderCreateRequest{
				// Provider names are account-wide. The local ID avoids collisions
				// between different hybridbox users choosing the same display name.
				Name: b.ID, TemplateID: req.TemplateID, VCPUs: req.VCPU, MemMiB: req.MemoryMiB,
				AutoSuspendAfterSeconds: req.AutoSuspendAfterSeconds,
				Metadata:                map[string]string{"hybridbox_id": b.ID},
			}, j.ID)
		} else {
			op, err = s.remote.Action(r.Context(), b.MachineID, j.Action, j.ID)
		}
		result, saveErr := s.saveRemoteResult(j.ID, op, err, firstSubmission)
		return result, 202, saveErr
	}, nil
}

func (s *Server) saveRemoteResult(id string, op ProviderOperation, callErr error, firstSubmission bool) (protocol.RemoteOperation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := get[remoteJournal](s.store.db, "remote-operation", id)
	if err != nil {
		return protocol.RemoteOperation{}, databaseUnavailable()
	}
	if j.SupersededBy != "" || remoteTerminal(j.State) {
		return j.RemoteOperation, nil
	}
	b, err := get[protocol.RemoteSandbox](s.store.db, "remote-sandbox", j.SandboxID)
	if err != nil {
		return j.RemoteOperation, databaseUnavailable()
	}
	if callErr == nil && (op.MachineID == "" || (b.MachineID != "" && b.MachineID != op.MachineID) ||
		(j.ProviderOperationID != "" && j.ProviderOperationID != op.ID) || op.Type != j.Action) {
		callErr = errors.New("provider operation identity mismatch")
	}
	// Overlapping polls can finish out of order. Ignore stale replies
	// before updating either the operation or its embedded machine.
	if j.ProviderOperationID != "" && (callErr != nil ||
		(j.State == "running" && op.State == "queued") ||
		(!op.UpdatedAt.IsZero() && op.UpdatedAt.Before(j.ProviderUpdatedAt))) {
		return j.RemoteOperation, nil
	}
	j.Error = ""
	if callErr != nil {
		var api *ProviderAPIError
		if firstSubmission && errors.As(callErr, &api) && api.Status >= 400 && api.Status < 500 {
			j.State, j.Error = "failed", s.remoteFailure(callErr)
			if j.Action == "create" {
				b.State = "failed"
			}
		} else {
			j.State, j.Error = "unknown", "Provider outcome unknown; retry the original request with the same Idempotency-Key"
		}
	} else {
		if !op.UpdatedAt.IsZero() {
			j.ProviderUpdatedAt = op.UpdatedAt
		}
		j.ProviderOperationID, j.State = op.ID, op.State
		b.MachineID = op.MachineID
		if op.State == "failed" {
			j.Error = s.remoteDisplayName() + " operation failed"
			if op.Error != nil {
				j.Error = s.remoteFailure(op.Error)
			}
			if j.Action == "create" {
				b.State = "failed"
			}
		}
		if b.LastOperationID == j.ID && op.State == "succeeded" {
			switch j.Action {
			case "create", "start", "resume":
				b.State = "running"
			case "stop":
				b.State = "stopped"
			case "suspend":
				b.State = "suspended"
			case "delete":
				b.State = "deleted"
			}
			b.Ready = false
		}
		if b.LastOperationID == j.ID && op.Machine != nil && op.Machine.ID == b.MachineID && j.Action != "delete" {
			applyRemoteMachine(&b, *op.Machine, s.now())
		}
	}
	j.UpdatedAt, b.UpdatedAt = s.now(), s.now()
	err = s.tx(func(tx *storeTx) error {
		if err := put(tx, "remote-operation", j.ID, j); err != nil {
			return err
		}
		return put(tx, "remote-sandbox", b.ID, b)
	})
	return j.RemoteOperation, err
}

func applyRemoteMachine(b *protocol.RemoteSandbox, m ProviderMachine, now time.Time) {
	b.State, b.Ready, b.UpdatedAt = m.State, m.Runtime.Ready && m.State == "running", now
	b.Resources = protocol.Resources{VCPU: m.Spec.VCPUs, MemoryMiB: m.Spec.MemMiB, DiskGiB: m.Spec.PersistentDiskGiB}
}

func (s *Server) prepareRemoteExec(r *http.Request, a actor, b protocol.RemoteSandbox) (remoteWork, error) {
	if err := s.remoteOwnerActive(b); err != nil {
		return nil, err
	}
	if b.MachineID == "" || b.State == "deleted" {
		return nil, fail(409, "invalid_state", "remote machine is unavailable")
	}
	if err := s.remoteIdle(b); err != nil {
		return nil, err
	}
	var req protocol.ExecRequest
	if err := read(r, &req); err != nil {
		return nil, err
	}
	if req.TimeoutSeconds == 0 {
		req.TimeoutSeconds = protocol.RemoteExecMaxSeconds
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" || req.PTY || !utf8.Valid(req.Stdin) ||
		req.TimeoutSeconds < 1 || req.TimeoutSeconds > protocol.RemoteExecMaxSeconds {
		return nil, fail(400, "invalid_request", "remote exec requires argv, UTF-8 stdin, no PTY and a timeout of 1–20 seconds")
	}
	input := ProviderExecRequest{Argv: req.Argv, Cwd: req.Cwd, Stdin: string(req.Stdin),
		Envs: req.Env, TimeoutSeconds: req.TimeoutSeconds}
	if err := input.Validate(); err != nil {
		return nil, fail(400, "invalid_request", "invalid remote command, environment or input size")
	}
	if err := s.tx(func(tx *storeTx) error { return s.audit(tx, a.subject, "remote.exec", b.ID) }); err != nil {
		return nil, err
	}
	return func() (any, int, error) {
		result, err := s.remote.Exec(r.Context(), b.MachineID, input)
		if err != nil {
			var uncertain *ProviderRequestError
			if errors.As(err, &uncertain) && uncertain.Unknown {
				return protocol.RemoteExecResult{ExecResult: protocol.ExecResult{State: "unknown", ExitCode: -1,
					Error: "Execution outcome unknown; the command was not retried"}}, 200, nil
			}
			return nil, 0, s.remoteAPIError(err)
		}
		return protocol.RemoteExecResult{ExecResult: protocol.ExecResult{Stdout: []byte(result.Stdout), Stderr: []byte(result.Stderr),
			ExitCode: result.ExitCode, State: "completed"}, TimedOut: result.TimedOut, Truncated: result.Truncated,
			InvalidUTF8: result.InvalidUTF8}, 200, nil
	}, nil
}

func (s *Server) remoteDisplayName() string {
	name := s.remote.Name()
	return strings.ToUpper(name[:1]) + name[1:]
}

func (s *Server) remoteFailure(err error) string {
	var api *ProviderAPIError
	if errors.As(err, &api) && len(api.Code) <= 80 {
		for _, c := range api.Code {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
				return s.remoteDisplayName() + " request failed"
			}
		}
		if api.Code != "" {
			return s.remoteDisplayName() + ": " + api.Code
		}
	}
	return s.remoteDisplayName() + " request failed"
}

func (s *Server) remoteAPIError(err error) error {
	if err == nil {
		return nil
	}
	status := http.StatusBadGateway
	var api *ProviderAPIError
	if errors.As(err, &api) {
		switch api.Status {
		case 400, 404, 409, 429:
			status = api.Status
		case 401, 403:
			status = 503
		}
	}
	return fail(status, "remote_provider_error", s.remoteFailure(err))
}
