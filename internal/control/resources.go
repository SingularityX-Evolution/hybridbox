package control

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

func (s *Server) services(w http.ResponseWriter, r *http.Request, a actor) error {
	if r.Method == "GET" {
		objects, err := listKinds(s.store.db, "service", "sandbox", "sandbox-shares", "revoked-member")
		if err != nil {
			return err
		}
		services, err := decodeKind[protocol.Service](objects, "service")
		if err != nil {
			return err
		}
		_, visible, err := s.sandboxInventory(a, objects)
		if err != nil {
			return err
		}
		out := []protocol.Service{}
		for _, service := range services {
			if a.projects[service.Project] && visible[service.SandboxID] {
				out = append(out, service)
			}
		}
		write(w, 200, out)
		return nil
	}
	if r.Method != "POST" {
		return fail(405, "method", "unsupported method")
	}
	var v protocol.Service
	if e := read(r, &v); e != nil {
		return e
	}
	b, e := get[protocol.Sandbox](s.store.db, "sandbox", v.SandboxID)
	if e != nil || !s.inProject(a, b.Project) || !canWrite(a, b.Owner) {
		return fail(403, "forbidden", "sandbox write permission required")
	}
	if b.AccessRevoked {
		return fail(403, "access_revoked", "sandbox access is revoked")
	}
	if b.Desired == "deleted" || !protocol.ValidID(v.Name) || v.Port < 1 || v.Port > 65535 {
		return fail(400, "invalid_request", "valid guest service required")
	}
	if protocol.IsBlockedGuestPort(v.Port, b.NetworkPolicy) {
		return fail(403, "reserved_port", "target port is reserved and cannot be registered")
	}
	if v.ID != "" || v.Owner != "" || (v.Project != "" && v.Project != a.project) {
		return fail(400, "invalid_request", "service identity is assigned by server")
	}
	all, e := list[protocol.Service](s.store.db, "service")
	if e != nil {
		return e
	}
	for _, old := range all {
		if s.inProject(a, old.Project) && old.SandboxID == v.SandboxID && old.Name == v.Name {
			if old.Port == v.Port {
				write(w, 200, old)
				return nil
			}
			return fail(409, "name_conflict", "service name already registered")
		}
	}
	v.ID = protocol.NewID("svc")
	v.Owner = b.Owner
	v.Project = a.project
	e = s.tx(func(tx *storeTx) error {
		if e := put(tx, "service", v.ID, v); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "service.create", v.ID)
	})
	if e != nil {
		return e
	}
	write(w, 201, v)
	return nil
}
func (s *Server) links(w http.ResponseWriter, r *http.Request, a actor) error {
	if r.Method == "GET" {
		v, e := list[protocol.Link](s.store.db, "link")
		if e != nil {
			return e
		}
		out := []protocol.Link{}
		for _, x := range v {
			if a.projects[x.Project] && canRead(a, x.Owner) {
				out = append(out, x)
			}
		}
		write(w, 200, out)
		return nil
	}
	if r.Method != "POST" {
		return fail(405, "method", "unsupported method")
	}
	var v protocol.Link
	if e := read(r, &v); e != nil {
		return e
	}
	src, e := get[protocol.Sandbox](s.store.db, "sandbox", v.SourceSandboxID)
	if e != nil || !s.inProject(a, src.Project) || !canWrite(a, src.Owner) {
		return fail(403, "forbidden", "source write permission required")
	}
	dst, e := get[protocol.Sandbox](s.store.db, "sandbox", v.TargetSandboxID)
	if e != nil || !s.inProject(a, dst.Project) || !canWrite(a, dst.Owner) {
		return fail(403, "forbidden", "target write permission required")
	}
	if src.AccessRevoked || dst.AccessRevoked {
		return fail(403, "access_revoked", "sandbox access is revoked")
	}
	service, e := get[protocol.Service](s.store.db, "service", v.ServiceID)
	if e != nil || !s.inProject(a, service.Project) || service.SandboxID != dst.ID {
		return fail(400, "invalid_service", "target service not found")
	}
	if src.Desired == "deleted" || dst.Desired == "deleted" || v.SourceSandboxID == v.TargetSandboxID || v.ListenPort < 1024 || v.ListenPort > 65535 || v.ID != "" || v.Owner != "" || v.Revoked || (v.Project != "" && v.Project != a.project) {
		return fail(400, "invalid_request", "invalid link specification")
	}
	all, e := list[protocol.Link](s.store.db, "link")
	if e != nil {
		return e
	}
	for _, old := range all {
		if s.inProject(a, old.Project) && !old.Revoked && old.SourceSandboxID == src.ID && old.ListenPort == v.ListenPort {
			if old.TargetSandboxID == dst.ID && old.ServiceID == service.ID {
				write(w, 200, old)
				return nil
			}
			return fail(409, "port_conflict", "source loopback port already assigned")
		}
	}
	v.ID = protocol.NewID("link")
	v.Project = a.project
	v.Owner = src.Owner
	e = s.tx(func(tx *storeTx) error {
		if e := put(tx, "link", v.ID, v); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "link.create", v.ID)
	})
	if e != nil {
		return e
	}
	write(w, 201, v)
	return nil
}

// IDs are global, names are project-local. Resolve a prior implicit ID
// before allocating another, even if the original collision has gone away.
func (s *Server) defaultStorageProfileID(a actor, name string) (string, error) {
	profiles, err := list[protocol.StorageProfile](s.store.db, "storage")
	if err != nil {
		return "", databaseUnavailable()
	}
	var existing string
	occupied := false
	for _, p := range profiles {
		if !s.inProject(a, p.Project) {
			occupied = occupied || p.ID == name
			continue
		}
		if p.ID == name {
			return name, nil
		}
		if p.Name == name {
			if existing != "" {
				return "", fail(409, "immutable_profile", "multiple profiles have this name, specify a profile ID")
			}
			existing = p.ID
		}
	}
	if existing != "" {
		return existing, nil
	}
	if !occupied {
		return name, nil
	}
	var suffix [6]byte
	rand.Read(suffix[:])
	// ValidID allows 63 ASCII characters including the dash and 12 hex digits.
	return name[:min(len(name), 50)] + "-" + hex.EncodeToString(suffix[:]), nil
}

func (s *Server) storageProfiles(w http.ResponseWriter, r *http.Request, a actor) error {
	if r.Method == "GET" {
		v, e := list[protocol.StorageProfile](s.store.db, "storage")
		if e != nil {
			return e
		}
		write(w, 200, visibleStorage(a, v))
		return nil
	}
	if r.Method != "POST" {
		return fail(405, "method", "unsupported method")
	}
	if e := requireOwner(a); e != nil {
		return e
	}
	var req struct {
		protocol.StorageProfile
		Config      map[string]json.RawMessage `json:"config"`
		SecretRefs  map[string]string          `json:"secret_refs"`
		Credentials json.RawMessage            `json:"credentials"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	defer clear(req.Credentials)
	v := req.StorageProfile
	if v.Driver == protocol.StorageDriverNervaFS {
		return previewDriver()
	}
	if v.StorageCredentialInfo != nil {
		return fail(400, "invalid_request", "credential metadata is read-only")
	}
	if !protocol.ValidID(v.Name) || (v.Project != "" && v.Project != a.project) {
		return fail(400, "invalid_request", "valid storage IDs and secret reference required")
	}
	if v.ID == "" && v.Driver != "" {
		id, err := s.defaultStorageProfileID(a, v.Name)
		if err != nil {
			return err
		}
		v.ID = id
	}
	if !protocol.ValidID(v.ID) {
		return fail(400, "invalid_request", "valid storage IDs and secret reference required")
	}
	v.Project = a.project
	var secret protocol.StorageSecret
	var env storageEnvelope
	if req.Credentials != nil || v.SecretID != "" || v.CredentialMode == protocol.StorageManaged {
		if v.Driver == "" || (v.CredentialMode != "" && v.CredentialMode != protocol.StorageManaged) ||
			req.SecretRefs != nil || len(v.SecretRefs()) != 0 || (req.Credentials != nil && v.SecretID != "") {
			return invalidCredentials()
		}
		if req.Credentials != nil {
			secret = protocol.StorageSecret{ID: protocol.NewID("credential"), Name: v.Name, Project: v.Project, Driver: v.Driver}
			var err error
			env, err = s.sealStorageSecret(&secret, req.Credentials, true)
			if err != nil {
				return err
			}
		} else {
			if !protocol.ValidID(v.SecretID) {
				return invalidCredentials()
			}
			var err error
			secret, err = get[protocol.StorageSecret](s.store.db, "storage-secret", v.SecretID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return databaseUnavailable()
			}
			if err != nil || secret.ID != v.SecretID || secret.Project != a.project || secret.Driver != v.Driver || secret.StorageCredentialInfo == nil || secret.CredentialMode != protocol.StorageManaged {
				return fail(400, "invalid_secret_ref", "storage secret reference is unavailable")
			}
			if s.storageKEK() == nil {
				return noStorageKEK()
			}
		}
		v.SecretID, v.CredentialMode, v.StorageCredentialInfo = secret.ID, protocol.StorageManaged, secret.StorageCredentialInfo
		req.SecretRefs = map[string]string{}
		for _, key := range secret.FieldKeys {
			req.SecretRefs[key] = protocol.ManagedStorageRef(secret.ID, key)
		}
	} else {
		if v.CredentialMode != "" && v.CredentialMode != protocol.StorageNodeLocal {
			return invalidCredentials()
		}
		v.CredentialMode = ""
	}
	if req.Config != nil || req.SecretRefs != nil {
		if err := v.ConfigureStorage(req.Config, req.SecretRefs); err != nil {
			return fail(400, "invalid_storage_profile", err.Error())
		}
	}
	if e := storage.ValidateProfile(v); e != nil {
		return fail(400, "invalid_request", e.Error())
	}
	if v.Driver != "" {
		v, _ = protocol.NormalizeStorageProfile(v)
	}
	old, lookup := get[protocol.StorageProfile](s.store.db, "storage", v.ID)
	if lookup == nil {
		if !s.inProject(a, old.Project) {
			return fail(404, "not_found", "storage profile not found")
		}
		old.Project = s.projectOf(old.Project)
		// Only an unchanged legacy row predates secret registration.
		if v.Driver == "" && !v.IsHostStorage() && reflect.DeepEqual(old, v) {
			write(w, 200, publicStorageProfile(old))
			return nil
		}
	} else if !errors.Is(lookup, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if v.Driver == "" {
		u, err := url.Parse(v.MetaURL)
		if err != nil || u.User != nil {
			return fail(400, "invalid_request", "legacy metadata URL user information is not accepted by this API")
		}
	}
	if v.CredentialMode != protocol.StorageManaged {
		if e := s.validateStorageSecretRefs(v, a); e != nil {
			return e
		}
	}
	if lookup == nil {
		if reflect.DeepEqual(old, v) {
			write(w, 200, publicStorageProfile(old))
			return nil
		}
		return fail(409, "immutable_profile", "create a new profile ID to change storage configuration")
	}
	err := s.tx(func(tx *storeTx) error {
		if req.Credentials != nil {
			if err := storeManagedSecret(tx, secret, env); err != nil {
				return err
			}
		}
		if e := put(tx, "storage", v.ID, v); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "storage.register", v.ID)
	})
	if err != nil {
		return err
	}
	write(w, 201, publicStorageProfile(v))
	return nil
}
func (s *Server) connection(w http.ResponseWriter, r *http.Request, a actor) error {
	var req protocol.ConnectionRequest
	if e := read(r, &req); e != nil {
		return e
	}
	if !transport.ValidPeerKey(req.SourcePeerKey) {
		return fail(400, "invalid_request", "source peer key required")
	}
	if req.SSHProfile != "" && (req.SSHProfile != protocol.SSHShell || req.Action != protocol.ActionSSHTunnel) {
		return fail(400, "ssh_profile", "only shell profile is supported for SSH")
	}
	dst, e := get[protocol.Sandbox](s.store.db, "sandbox", req.SandboxID)
	if e != nil {
		if !errors.Is(e, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		return fail(404, "not_found", "sandbox not found")
	}
	if !s.inProject(a, dst.Project) {
		return fail(404, "not_found", "sandbox not found")
	}
	now := s.now()
	g := protocol.Grant{ID: protocol.NewID("grant"), Project: a.project, Actor: a.subject, SourcePeerKey: req.SourcePeerKey, TargetNodeID: dst.NodeID, TargetSandboxID: dst.ID, TargetGeneration: dst.Generation, Action: req.Action, ServiceID: req.ServiceID, TargetPort: req.TargetPort, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if a.node != nil {
		if req.LinkID == "" || req.Action != "connect" || req.SourcePeerKey != a.node.PeerKey {
			return fail(403, "forbidden", "device connections require matching link and peer")
		}
		link, e := get[protocol.Link](s.store.db, "link", req.LinkID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if e != nil || !s.inProject(a, link.Project) || link.Revoked || link.TargetSandboxID != dst.ID || link.ServiceID != req.ServiceID {
			return fail(403, "forbidden", "link unavailable")
		}
		src, e := get[protocol.Sandbox](s.store.db, "sandbox", link.SourceSandboxID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if e != nil || !s.inProject(a, src.Project) || src.AccessRevoked || src.NodeID != a.node.ID || src.Observed != "running" || src.Readiness != "ready" || src.Desired != "running" {
			return fail(403, "forbidden", "source sandbox unavailable")
		}
		role, e := s.tenant.MemberRole(s.store.db, a.project, link.Owner)
		if e != nil {
			return e
		}
		if role == "" || role == "viewer" {
			return fail(403, "forbidden", "source sandbox unavailable")
		}
		if !s.online(*a.node) {
			return fail(409, "node_offline", "source node unavailable")
		}
		g.Actor = link.Owner
		g.SourceNodeID = src.NodeID
		g.SourceSandboxID = src.ID
		g.SourceGeneration = src.Generation
		g.LinkID = link.ID
	} else {
		access, err := s.sandboxAccess(s.store.db, a, dst)
		if err != nil {
			return err
		}
		if req.LinkID != "" || !access.Use {
			if req.LinkID == "" && dst.AccessRevoked && canWrite(a, dst.Owner) {
				return fail(409, "not_ready", "target sandbox is not ready")
			}
			return fail(403, "forbidden", "sandbox use permission required")
		}
	}
	if dst.AccessRevoked || dst.Desired != "running" || dst.Observed != "running" || dst.Readiness != "ready" {
		return fail(409, "not_ready", "target sandbox is not ready")
	}
	var sshBinding *protocol.SSHBinding
	switch req.Action {
	case protocol.ActionSSHTunnel:
		if req.ServiceID != "" || req.TargetPort != 0 || a.node != nil || req.LinkID != "" {
			return fail(400, "invalid_request", "SSH requires a direct sandbox connection")
		}
		sshBinding, e = s.sshBinding(dst, a.subject)
		if e != nil {
			return e
		}
		g.SSHProfile = protocol.SSHShell
		g.TargetBootID = dst.BootID
		g.SSHHostKeySHA256 = sshBinding.HostKeySHA256
		g.SSHKeyRevision = sshBinding.KeyRevision
	case "exec":
		if req.ServiceID != "" || req.TargetPort != 0 || a.node != nil {
			return fail(400, "invalid_request", "exec cannot specify service, target port or device identity")
		}
	case "connect":
		if req.TargetPort != 0 {
			return fail(400, "invalid_request", "connect cannot specify target port")
		}
		v, e := get[protocol.Service](s.store.db, "service", req.ServiceID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return databaseUnavailable()
		}
		if e != nil || !s.inProject(a, v.Project) || v.SandboxID != dst.ID {
			return fail(403, "forbidden", "target service unavailable")
		}
		if protocol.IsBlockedGuestPort(v.Port, dst.NetworkPolicy) {
			return fail(403, "reserved_port", "target port is reserved and cannot be forwarded")
		}
	case "port-forward":
		if req.ServiceID != "" || req.LinkID != "" || a.node != nil {
			return fail(400, "invalid_request", "port-forward cannot specify service, link or device identity")
		}
		if req.TargetPort < 1 || req.TargetPort > 65535 {
			return fail(400, "invalid_port", "target_port must be between 1 and 65535")
		}
		if protocol.IsBlockedGuestPort(req.TargetPort, dst.NetworkPolicy) {
			return fail(403, "reserved_port", "target port is reserved and cannot be forwarded")
		}
	default:
		return fail(400, "invalid_action", "connection action must be exec, connect, port-forward or ssh-tunnel")
	}
	n, e := get[protocol.Node](s.store.db, "node", dst.NodeID)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return databaseUnavailable()
	}
	if e == nil && !s.inProject(a, n.Project) {
		return fail(404, "not_found", "node not found")
	}
	// Lease acquisition clears both listener fields. A live, eligible
	// managed node in that interval cannot yet have received a command.
	if e == nil && req.Action == "exec" && n.OwnerKind == "project" && n.Address == "" && n.PeerKey == "" {
		if err := s.nodeEligible(n); err != nil {
			return err
		}
		if _, err := s.currentNodeLease(n.ID); err != nil {
			return err
		}
		write(w, http.StatusConflict, struct {
			protocol.APIError
			Dispatched bool `json:"dispatched"`
		}{APIError: protocol.APIError{Code: "transient_not_ready", Message: "node listener pending"}})
		return nil
	}
	if e != nil || !s.online(n) {
		return fail(409, "node_offline", "target node unavailable")
	}
	if e := s.nodeEligible(n); e != nil {
		return e
	}
	if n.OwnerKind == "project" {
		lease, err := s.currentNodeLease(n.ID)
		if err != nil {
			return err
		}
		g.TargetLeaseEpoch = lease.Epoch
	}
	if a.node != nil && a.node.OwnerKind == "project" {
		instance, epoch := leaseRequestProof(r)
		lease, err := s.checkNodeLease(*a.node, instance, epoch)
		if err != nil {
			return err
		}
		g.SourceLeaseEpoch = lease.Epoch
	}
	g.PolicyRevision, e = policyRevision(s.store.db)
	if e != nil {
		return e
	}
	if sshBinding != nil && !matchesSSH(g, sshBinding, n.PeerKey) {
		return fail(409, "ssh_stale", "SSH identity changed")
	}
	signed, e := authz.Sign(s.grantKey, g)
	if e != nil {
		return e
	}
	e = s.tx(func(tx *storeTx) error {
		if e := put(tx, "grant", g.ID, g); e != nil {
			return e
		}
		return s.audit(tx, g.Actor, "connection.issue", g.ID)
	})
	if e != nil {
		return e
	}
	write(w, 201, protocol.Connection{Address: n.Address, Grant: signed, SSH: sshBinding})
	return nil
}
func (s *Server) online(n protocol.Node) bool {
	return !n.Revoked && n.Address != "" && n.PeerKey != "" && s.now().Sub(n.LastSeen) <= 30*time.Second
}
func (s *Server) revoke(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}
	if e := read(r, &req); e != nil {
		return e
	}
	if req.ID == "" {
		return fail(400, "invalid_request", "revocation target required")
	}
	if req.Kind == "member" {
		if e := requireOwner(a); e != nil {
			return e
		}
		if req.ID == a.subject {
			return fail(409, "self_revocation", "owner cannot revoke their own active membership")
		}
		// Stop cached allows before any blocking read or uncertain mutation.
		// Even a failed commit can have persisted: only a new database read
		// may make this projection available again.
		if _, static := s.tenant.(staticTenant); static {
			s.identityPolicy.invalidate()
			defer func() { _ = s.loadIdentityPolicy(r.Context(), time.Now()) }()
		}
	}
	grants, e := list[protocol.Grant](s.store.db, "grant")
	if e != nil {
		return e
	}
	var clearPorts []string
	revokedNodes := map[string]bool{}
	e = s.tx(func(tx *storeTx) error {
		match := func(g protocol.Grant) bool { return false }
		switch req.Kind {
		case "node":
			if e := requireOwner(a); e != nil {
				return e
			}
			n, e := get[protocol.Node](tx, "node", req.ID)
			if e != nil || !s.inProject(a, n.Project) {
				return fail(404, "not_found", "node not found")
			}
			n.Revoked = true
			revokedNodes[n.ID] = true
			if e = put(tx, "node", n.ID, n); e != nil {
				return e
			}
			s.revocations.MarkTx(tx)
			sandboxes, err := list[protocol.Sandbox](tx, "sandbox")
			if err != nil {
				return err
			}
			for _, b := range sandboxes {
				if !s.inProject(a, b.Project) || b.NodeID != n.ID {
					continue
				}
				if err := s.metering.OnSandboxWindowClose(tx, b, "NodeRevoked", s.now()); err != nil {
					return err
				}
				if err := s.tenant.ReleaseQuota(tx, b.ID, "NodeRevoked"); err != nil {
					return err
				}
				if err := s.revokeWorkload(tx, b.ID, ""); err != nil {
					return err
				}
				if err := s.updateSandboxProcesses(tx, b.ID, "unknown", "NodeRevoked"); err != nil {
					return err
				}
				clearPorts = append(clearPorts, b.ID)
			}
			if err := s.cancelActiveOperations(tx, "node revoked", func(op protocol.Operation) bool {
				return op.NodeID == n.ID
			}); err != nil {
				return err
			}
			match = func(g protocol.Grant) bool { return g.TargetNodeID == req.ID || g.SourceNodeID == req.ID }
		case "member":
			if e := s.tenant.RevokeMember(tx, a, req.ID); e != nil {
				return e
			}
			s.revocations.MarkTx(tx)
			if err := s.recheckSSH(tx, map[string]bool{a.project: true}, req.ID); err != nil {
				return err
			}
			match = func(g protocol.Grant) bool { return g.Actor == req.ID }
			nodes, e := list[protocol.Node](tx, "node")
			if e != nil {
				return e
			}
			for _, n := range nodes {
				if s.inProject(a, n.Project) && n.Owner == req.ID && n.OwnerKind != "project" {
					n.Revoked = true
					revokedNodes[n.ID] = true
					if e = put(tx, "node", n.ID, n); e != nil {
						return e
					}
				}
			}
			sandboxes, e := list[protocol.Sandbox](tx, "sandbox")
			if e != nil {
				return e
			}
			revokedSandboxes := map[string]bool{}
			for _, b := range sandboxes {
				if !s.inProject(a, b.Project) || b.Owner != req.ID {
					continue
				}
				b.AccessRevoked = true
				b.Readiness = "notready"
				b.Reason = "AccessRevoked"
				b.UpdatedAt = s.now()
				if err := s.metering.OnSandboxWindowClose(tx, b, "AccessRevoked", b.UpdatedAt); err != nil {
					return err
				}
				if err := s.tenant.ReleaseQuota(tx, b.ID, "AccessRevoked"); err != nil {
					return err
				}
				if e = s.revokeWorkload(tx, b.ID, ""); e != nil {
					return e
				}
				if e = s.updateSandboxProcesses(tx, b.ID, "unknown", "AccessRevoked"); e != nil {
					return e
				}
				revokedSandboxes[b.ID] = true
				clearPorts = append(clearPorts, b.ID)
				if e = put(tx, "sandbox", b.ID, b); e != nil {
					return e
				}
			}
			ops, e := list[queuedOperation](tx, "operation")
			if e != nil {
				return e
			}
			for _, op := range ops {
				if !s.inProject(a, op.Project) {
					continue
				}
				creating := op.Action == "create" || op.Action == "start" || op.Action == "snapshot-create"
				if op.Action == "resize" && op.State != "pending" {
					continue // Resolve the node's possible commit before releasing the resize.
				}
				if op.active() && (op.Actor == req.ID || (revokedSandboxes[op.SandboxID] && creating)) {
					if op.hasPendingQuota() && !revokedSandboxes[op.SandboxID] {
						if err := s.tenant.ReleaseQuota(tx, op.SandboxID, "cancelled"); err != nil {
							return err
						}
					}
					if err := s.cancelOperation(tx, op, "access revoked"); err != nil {
						return err
					}
				}
			}
			links, e := list[protocol.Link](tx, "link")
			if e != nil {
				return e
			}
			for _, l := range links {
				if !s.inProject(a, l.Project) {
					continue
				}
				if l.Owner == req.ID || revokedSandboxes[l.SourceSandboxID] || revokedSandboxes[l.TargetSandboxID] {
					l.Revoked = true
					if e = put(tx, "link", l.ID, l); e != nil {
						return e
					}
				}
			}
			match = func(g protocol.Grant) bool {
				return g.Actor == req.ID || revokedNodes[g.SourceNodeID] || revokedNodes[g.TargetNodeID] || revokedSandboxes[g.SourceSandboxID] || revokedSandboxes[g.TargetSandboxID]
			}
		case "link":
			l, e := get[protocol.Link](tx, "link", req.ID)
			if e != nil || !s.inProject(a, l.Project) || !canWrite(a, l.Owner) {
				return fail(403, "forbidden", "link write permission required")
			}
			l.Revoked = true
			if e = put(tx, "link", l.ID, l); e != nil {
				return e
			}
			s.revocations.MarkTx(tx)
			match = func(g protocol.Grant) bool { return g.LinkID == req.ID }
		case "grant":
			g, e := get[protocol.Grant](tx, "grant", req.ID)
			if e != nil || !s.inProject(a, g.Project) || !canWrite(a, g.Actor) {
				return fail(403, "forbidden", "grant ownership required")
			}
			match = func(g protocol.Grant) bool { return g.ID == req.ID }
		default:
			return fail(400, "invalid_request", "revocation kind must be node, member, link or grant")
		}
		for _, g := range grants {
			if s.inProject(a, g.Project) && match(g) && s.now().Before(g.ExpiresAt) {
				if e := s.revokeGrant(tx, g.ID); e != nil {
					return e
				}
			}
		}
		if e := bumpPolicy(tx); e != nil {
			return e
		}
		return s.audit(tx, a.subject, "revoke."+req.Kind, req.ID)
	})
	if e != nil {
		return e
	}
	for id := range revokedNodes {
		s.cancelCreator(id)
		s.evictNodeSSHReports(id)
	}
	for _, id := range clearPorts {
		delete(s.sshReports, id)
		delete(s.listeningPorts, id)
	}
	write(w, 200, map[string]bool{"revoked": true})
	return nil
}
