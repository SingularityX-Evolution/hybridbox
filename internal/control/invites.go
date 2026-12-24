package control

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Public metadata deliberately has no token or token hash field.
type inviteInfo struct {
	ID        string    `json:"invite_id"`
	ProjectID string    `json:"project_id"`
	OrgID     string    `json:"org_id"`
	Role      string    `json:"role"`
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type storedInvite struct {
	inviteInfo
	TokenHash string `json:"token_hash"`
}

// The primary key is the token digest. A per-project list of at most 16
// digests bounds owner lookups without scanning other tenants' objects.
// Expired records are collected on the next issuance or revocation.
func projectInvites(q querier, project string) ([]storedInvite, error) {
	keys, err := get[[]string](q, "project-invite-index", project)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]storedInvite, 0, len(keys))
	for _, key := range keys {
		inv, err := get[storedInvite](q, "project-invite", key)
		if err != nil || inv.ProjectID != project || inv.TokenHash != key {
			return nil, databaseUnavailable()
		}
		out = append(out, inv)
	}
	return out, nil
}

func (d *tenantDirectory) invites(w http.ResponseWriter, r *http.Request, a actor, tail []string) error {
	if err := requireOwner(a); err != nil {
		return err
	}
	if len(tail) > 1 {
		return tenantMissing()
	}
	now := d.s.now().UTC().Truncate(time.Millisecond)
	var revokeID, token string
	var created storedInvite
	switch {
	case r.Method == "GET" && len(tail) == 0:
		items, err := projectInvites(d.s.store.db, a.project)
		if err != nil {
			return err
		}
		visible := []inviteInfo{}
		for _, item := range items {
			if now.Before(item.ExpiresAt) {
				visible = append(visible, item.inviteInfo)
			}
		}
		write(w, 200, visible)
		return nil
	case r.Method == "POST" && len(tail) == 0:
		// Omitted fields inherit defaults, explicit nulls are invalid.
		role, ttl, maxUses := "operator", 86400, 5
		req := &struct {
			Role    *string `json:"role"`
			TTL     *int    `json:"ttl_seconds"`
			MaxUses *int    `json:"max_uses"`
		}{&role, &ttl, &maxUses}
		if err := read(r, &req); err != nil {
			return err
		}
		if req == nil || req.Role == nil || req.TTL == nil || req.MaxUses == nil ||
			!validTenantRole(role) || ttl < 300 || ttl > 604800 || maxUses < 1 || maxUses > 50 {
			return tenantInvalid()
		}
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		token = base64.RawURLEncoding.EncodeToString(raw[:])
		created = storedInvite{
			TokenHash: hash(token),
			inviteInfo: inviteInfo{
				ID: protocol.NewID("invite"), ProjectID: a.project, OrgID: a.orgID,
				Role: role, MaxUses: maxUses, CreatedBy: a.subject,
				CreatedAt: now, ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
			},
		}
	case r.Method == "DELETE" && len(tail) == 1:
		revokeID = tail[0]
		if !protocol.ValidID(revokeID) {
			return tenantMissing()
		}
	default:
		return tenantMethod()
	}
	err := d.s.tx(func(tx *storeTx) error {
		items, err := projectInvites(tx, a.project)
		if err != nil {
			return err
		}
		keys := []string{}
		found := false
		for _, item := range items {
			if item.ID != revokeID && now.Before(item.ExpiresAt) {
				keys = append(keys, item.TokenHash)
				continue
			}
			found = found || item.ID == revokeID
			if _, err := tx.Exec("DELETE FROM objects WHERE kind='project-invite' AND id=$1", item.TokenHash); err != nil {
				return err
			}
		}
		action, id := "invite.revoke", revokeID
		if revokeID != "" {
			if !found {
				return tenantMissing()
			}
		} else {
			if len(keys) >= 16 {
				return fail(429, "quota_exceeded", "active invite limit reached")
			}
			if err := put(tx, "project-invite", created.TokenHash, created); err != nil {
				return err
			}
			keys = append(keys, created.TokenHash)
			action, id = "invite.create", created.ID
		}
		if err := put(tx, "project-invite-index", a.project, keys); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, action, a.project+"/"+id)
	})
	if err != nil {
		return err
	}
	if revokeID != "" {
		write(w, 200, map[string]bool{"revoked": true})
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, 201, struct {
		inviteInfo
		Token string `json:"token"`
	}{created.inviteInfo, token})
	return nil
}

func (d *tenantDirectory) acceptInvite(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Token string `json:"token"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	if len(req.Token) != 43 {
		return tenantInvalid()
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(req.Token); err != nil || len(raw) != 32 {
		return tenantInvalid()
	}
	key := hash(req.Token)
	var result struct {
		ProjectID     string `json:"project_id"`
		OrgID         string `json:"org_id"`
		Name          string `json:"name"`
		Role          string `json:"role"`
		AlreadyMember bool   `json:"already_member"`
	}
	// Server.mu serializes control writes, including revocation and redemption.
	// Persist consumption and membership in a single transaction so a failed
	// grant never spends a use.
	err := d.s.tx(func(tx *storeTx) error {
		var revoked int
		err := tx.QueryRow("SELECT 1 FROM objects WHERE kind='revoked-member' AND id=$1", a.subject).Scan(&revoked)
		if err == nil {
			return tenantDenied()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		inv, err := get[storedInvite](tx, "project-invite", key)
		if errors.Is(err, sql.ErrNoRows) {
			return tenantMissing()
		}
		if err != nil {
			return err
		}
		now := d.s.now().UTC()
		if inv.TokenHash != key || !now.Before(inv.ExpiresAt) || inv.Uses >= inv.MaxUses || !validTenantRole(inv.Role) {
			return tenantMissing()
		}
		err = tx.QueryRow("SELECT p.name"+activeProjectsSQL+" AND p.project_id=$1 AND o.org_id=$2", inv.ProjectID, inv.OrgID).Scan(&result.Name)
		if errors.Is(err, sql.ErrNoRows) {
			return tenantMissing()
		}
		if err != nil {
			return err
		}
		result.ProjectID, result.OrgID = inv.ProjectID, inv.OrgID
		role, err := d.MemberRole(tx, inv.ProjectID, a.subject)
		if err != nil {
			return err
		}
		if err = saveUserProfile(tx, a); err != nil {
			return err
		}
		if role != "" {
			result.AlreadyMember, result.Role = true, role
			return nil
		}
		// A valid invitation reauthorizes a project-local removal. Retain any
		// stricter quota set before removal, including platform-admin limits.
		result.Role = inv.Role
		inv.Uses++
		if err = put(tx, "project-invite", key, inv); err != nil {
			return err
		}
		member := protocol.ProjectMember{
			ProjectID: inv.ProjectID, OrgID: inv.OrgID, Subject: a.subject,
			Role: inv.Role, AddedBy: inv.CreatedBy, AddedAt: now,
		}
		if err = storeMember(tx, member); err != nil {
			return err
		}
		limits, err := readLimits(tx, inv.OrgID, inv.ProjectID, a.subject)
		if err != nil {
			return err
		}
		if _, exists := limits["user"]; !exists && d.s.cfg.DefaultQuota != (protocol.QuotaSpec{}) {
			if err = setQuota(tx, "user", userQuotaID(inv.ProjectID, a.subject), d.s.cfg.DefaultQuota); err != nil {
				return err
			}
		}
		if err = bumpPolicy(tx); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, "invite.accept", inv.ProjectID+"/"+inv.ID)
	})
	if err != nil {
		return err
	}
	write(w, 200, result)
	return nil
}
