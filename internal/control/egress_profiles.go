package control

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

func (s *Server) requireChoice(w http.ResponseWriter, a actor, b protocol.Sandbox) error {
	p := b.NetworkPolicy
	if p != nil {
		switch p.EgressMode {
		case protocol.EgressModeCreator, protocol.EgressModeRelay, protocol.EgressModeDisabled:
			return nil
		case protocol.EgressModeHost:
			if a.role == "owner" && slices.Contains(s.cfg.AllowNodePublicEgressProjects, a.project) && !p.AllowPublicInternet && len(p.L4Allowlist) == 0 {
				return nil
			}
		}
	}
	if s.cfg.EgressChoice == "warn" && (p == nil || p.EgressMode == "" && !p.AllowPublicInternet && len(p.L4Allowlist) == 0) {
		w.Header().Set("Warning", `299 hbx "explicit egress choice required"`)
		return s.audit(s.store.db, a.subject, "egress.choice.warning", a.project)
	}
	return fail(400, "egress_choice_required", "choose creator, Clash (relay) or offline explicitly")
}

func (h creatorPolicy) migrate(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Sandbox  string `json:"sandbox_id"`
		Creator  string `json:"creator"`
		Revision int64  `json:"revision"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	if a.node != nil || (a.role != "owner" && a.role != "operator") {
		return egressDenied()
	}
	err := h.s.tx(func(tx *storeTx) error {
		b, err := get[protocol.Sandbox](tx, "sandbox", req.Sandbox)
		if err != nil || b.Project != a.project || b.Owner != a.subject || b.AccessRevoked {
			return egressDenied()
		}
		if b.Revision != req.Revision || b.Observed != "stopped" || b.Desired != "stopped" {
			return fail(409, "invalid_state", "migration requires a stopped sandbox at the expected revision")
		}
		ops, err := list[protocol.Operation](tx, "operation")
		if err != nil {
			return err
		}
		for _, op := range ops {
			if op.SandboxID == b.ID && (op.State == "running" || op.State == "pending" || op.State == "unknown") {
				return fail(409, "operation_pending", "reconcile outstanding operations first")
			}
		}
		n, err := get[protocol.Node](tx, "node", b.NodeID)
		if err != nil || n.Revoked {
			return egressDenied()
		}
		if b.Capsule != nil || (b.NetworkPolicy != nil && b.NetworkPolicy.Locality != nil) {
			return egressDenied()
		}
		b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: req.Creator, ProxyPublicWeb: true}
		if err = h.s.checkSandboxFeatures(n, b); err != nil {
			return err
		}
		if err = h.ValidateEgressPolicy(tx, a, b); err != nil {
			return err
		}
		b.Generation++
		b.Revision++
		b.UpdatedAt = h.s.now()
		if err = put(tx, "sandbox", b.ID, b); err != nil {
			return err
		}
		if err = bumpPolicy(tx); err != nil {
			return err
		}
		return h.s.audit(tx, a.subject, "egress.set", b.ID)
	})
	if err == nil {
		write(w, 200, map[string]bool{"updated": true})
	}
	return err
}

type sealedProfile struct {
	ID, Project, Owner, Kind, Fingerprint, WrappedDEK string
	CreatedAt                                         time.Time
	Sealed                                            []byte
}

func (p sealedProfile) aad() []byte {
	data, _ := json.Marshal([]string{"egress-profile", p.ID, p.Project, p.Owner, p.Kind, p.Fingerprint})
	return data
}
func profileCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (h creatorPolicy) managed(n protocol.Node) bool {
	return n.OwnerKind == "project" && n.Owner == n.Project && slices.Contains(h.s.cfg.ManagedRelays, n.ID)
}
func (h creatorPolicy) validateRelay(q querier, n protocol.Node, b protocol.Sandbox) error {
	if !h.managed(n) || n.Project != b.Project {
		return egressDenied()
	}
	p, err := get[sealedProfile](q, "egress-profile", b.NetworkPolicy.EgressProfileID)
	if err != nil || p.Project != b.Project || p.Owner != b.Owner || p.ID != b.NetworkPolicy.EgressProfileID || (p.Kind == "logical" && b.NetworkPolicy.Locality == nil) {
		return egressDenied()
	}
	return nil
}

func (h creatorPolicy) profile(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node != nil || (a.role != "owner" && a.role != "operator") {
		return egressDenied()
	}
	m, ok := h.s.snapshots.(*snapshotManagerImpl)
	if !ok || m.kek == nil {
		return fail(503, "egress_kek_unavailable", "profile encryption unavailable")
	}
	var req egress.ProfileRequest
	defer func() { clear(req.URL) }()
	if err := read(r, &req); err != nil {
		return err
	}
	p := sealedProfile{ID: protocol.NewID("egp"), Owner: a.subject, Project: a.project, Kind: "proxy", CreatedAt: h.s.now().UTC()}
	if req.LogicalID != "" {
		if a.role != "owner" || len(req.URL) != 0 || !egress.LogicalEndpoint(req.LogicalID) {
			return egressDenied()
		}
		p.Kind = "logical"
		p.Fingerprint = hash(req.LogicalID)[:16]
		req.URL = []byte(req.LogicalID)
	} else {
		u, err := egress.ManagedUpstream(req.URL, h.s.cfg.AllowInsecureProxyAuth)
		if err != nil {
			return fail(400, "invalid_proxy", "invalid or prohibited proxy address")
		}
		defer u.Clear()
		p.Fingerprint = u.Fingerprint()
	}
	// Idempotent CLI retries use a scoped opaque key, never a URL digest.
	if r.Header.Get("Idempotency-Key") != "" {
		key, err := idempotencyKey(r)
		if err != nil {
			return err
		}
		scope, _ := json.Marshal([]string{a.project, a.subject, key})
		p.ID = "egp-" + hash(string(scope))[:40]
	}
	key, err := snapshot.GenerateDEK()
	if err != nil {
		return egressDenied()
	}
	defer clear(key)
	p.WrappedDEK, err = m.kek.WrapDEKBundle(p.Project, p.ID, snapshot.DEKBundle{Primary: key})
	if err != nil {
		return egressDenied()
	}
	box, err := profileCipher(key)
	if err != nil {
		return egressDenied()
	}
	p.Sealed = box.Seal(nil, nil, req.URL, p.aad())
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	status := http.StatusCreated
	err = h.s.tx(func(tx *storeTx) error {
		// A racing retry must never replace the upstream of a bound profile.
		result, err := tx.Exec("INSERT INTO objects(kind,id,data) VALUES($1,$2,$3) ON CONFLICT(kind,id) DO NOTHING", "egress-profile", p.ID, data)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			old, err := get[sealedProfile](tx, "egress-profile", p.ID)
			if err != nil {
				return databaseUnavailable()
			}
			raw, err := old.open(m.kek)
			defer clear(raw)
			if err != nil || old.Owner != a.subject || old.Project != a.project || old.Kind != p.Kind || subtle.ConstantTimeCompare(req.URL, raw) != 1 {
				return fail(409, "idempotency_conflict", "profile request changed")
			}
			status = http.StatusOK
			p = old
			return nil
		}
		return h.s.audit(tx, a.subject, "egress.profile.create", p.ID)
	})
	if err != nil {
		return err
	}
	write(w, status, egress.Profile{ID: p.ID, Kind: p.Kind, HostFingerprint: p.Fingerprint})
	return nil
}

func (h creatorPolicy) material(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.node == nil || !h.managed(*a.node) || a.node.Role != protocol.NodeRoleEgressOnly {
		return egressDenied()
	}
	var req egress.CheckRequest
	if err := read(r, &req); err != nil {
		return err
	}
	db := h.s.store.db
	g, err := get[protocol.Grant](db, "grant", req.GrantID)
	if err != nil || g.TargetNodeID != a.node.ID || req.NodeID != a.node.ID || g.TargetSandboxID != req.SandboxID || g.Project != a.project || h.AllowEgressGrant(db, g) != nil || !h.proof(r, *a.node) {
		return egressDenied()
	}
	b, err := get[protocol.Sandbox](db, "sandbox", req.SandboxID)
	if err != nil || b.NetworkPolicy == nil || b.NetworkPolicy.EgressMode != protocol.EgressModeRelay {
		return egressDenied()
	}
	p, err := get[sealedProfile](db, "egress-profile", b.NetworkPolicy.EgressProfileID)
	m, ok := h.s.snapshots.(*snapshotManagerImpl)
	if err != nil || !ok || m.kek == nil {
		return egressDenied()
	}
	raw, err := p.open(m.kek)
	if err != nil {
		return egressDenied()
	}
	defer clear(raw)
	if p.Kind == "logical" {
		if b.NetworkPolicy.Locality == nil || b.NetworkPolicy.Locality.Check(b.NetworkPolicy) != nil || !egress.LogicalEndpoint(string(raw)) || !h.s.now().Before(g.ExpiresAt) {
			return egressDenied()
		}
		w.Header().Set("Cache-Control", "no-store")
		write(w, 200, egress.ProfileRequest{LogicalID: string(raw)})
		return nil
	}
	u, err := egress.ManagedUpstream(raw, h.s.cfg.AllowInsecureProxyAuth)
	defer u.Clear()
	if err != nil || !h.s.now().Before(g.ExpiresAt) {
		return egressDenied()
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, 200, egress.ProfileRequest{URL: raw})
	return nil
}

func (h creatorPolicy) proof(r *http.Request, n protocol.Node) bool {
	instance, epoch := leaseRequestProof(r)
	_, err := h.s.checkNodeLease(n, instance, epoch)
	return err == nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0
}

func (p sealedProfile) open(ring *snapshot.KEKRing) ([]byte, error) {
	keys, err := ring.UnwrapDEKBundle(p.Project, p.ID, p.WrappedDEK)
	if err != nil {
		return nil, egressDenied()
	}
	defer clear(keys.Primary)
	box, err := profileCipher(keys.Primary)
	if err != nil {
		return nil, egressDenied()
	}
	raw, err := box.Open(nil, nil, p.Sealed, p.aad())
	if err != nil {
		return nil, egressDenied()
	}
	return raw, nil
}
