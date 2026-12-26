package control

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func displayText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s))
}

func saveUserProfile(q querier, a actor) error {
	if a.token == nil || a.token.Subject != a.subject {
		return nil
	}
	var claims map[string]any
	if a.token.Claims(&claims) != nil {
		return nil
	}
	field := func(key string) string {
		value, _ := claims[key].(string)
		chars := []rune(displayText(value))
		return string(chars[:min(128, len(chars))])
	}
	next := protocol.UserProfile{PreferredUsername: field("preferred_username"), Name: field("name"), Email: field("email")}
	if next == (protocol.UserProfile{}) {
		return nil
	}
	old, err := get[protocol.UserProfile](q, "user-profile", a.subject)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if old == next {
		return nil
	}
	return put(q, "user-profile", a.subject, next)
}

func (d *tenantDirectory) canCreateTeam(q querier, subject string, admin bool) (bool, error) {
	if admin {
		return true, nil
	}
	if d.s.cfg.MaxOrgsPerUser == 0 {
		return false, nil
	}
	var n int
	err := q.QueryRow("SELECT COUNT(*) FROM organizations WHERE created_by=$1 AND personal=0 AND disabled=0", subject).Scan(&n)
	return n < d.s.cfg.MaxOrgsPerUser, err
}

func (d *tenantDirectory) createWorkspace(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := read(r, &req); err != nil {
		return err
	}
	req.Name = displayText(req.Name)
	if req.Name == "" {
		req.Name = req.Slug
	}
	if !protocol.ValidID(req.Slug) || utf8.RuneCountInString(req.Name) > 80 {
		return tenantInvalid()
	}
	space := protocol.Workspace{
		ProjectID: protocol.NewID("project"), OrgID: protocol.NewID("org"),
		Name: req.Name, Slug: req.Slug, OrgName: req.Name, Role: "owner",
	}
	err := d.s.tx(func(tx *storeTx) error {
		admin, err := d.platformAdmin(tx, a)
		if err != nil {
			return err
		}
		allowed, err := d.canCreateTeam(tx, a.subject, admin)
		if err != nil {
			return err
		}
		if !allowed {
			if d.s.cfg.MaxOrgsPerUser == 0 {
				return platformDenied()
			}
			return fail(429, "quota_exceeded", "active team limit reached")
		}
		if d.s.cfg.RegistrationRPS > 0 || d.s.cfg.RegistrationSubjectRPS > 0 {
			if err := d.checkRegistrationBlock(tx, a.subject); err != nil {
				return err
			}
			if err := d.s.admitRegistration(a.subject); err != nil {
				return err
			}
		}
		var exists int
		err = tx.QueryRow("SELECT 1 FROM organizations WHERE slug=$1", space.Slug).Scan(&exists)
		if err == nil {
			return fail(409, "slug_conflict", "slug already in use")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		now := d.s.now().UTC().Truncate(time.Millisecond)
		if _, err = tx.Exec(insertOrgSQL, space.OrgID, space.Slug, space.Name, a.subject, 0, now.UnixMilli()); err != nil {
			return err
		}
		if _, err = tx.Exec(insertProjectSQL, space.ProjectID, space.OrgID, space.Slug, space.Name, a.subject, now.UnixMilli()); err != nil {
			return err
		}
		owner := protocol.ProjectMember{
			ProjectID: space.ProjectID, OrgID: space.OrgID, Subject: a.subject,
			Role: space.Role, AddedBy: a.subject, AddedAt: now,
		}
		if err = storeMember(tx, owner); err != nil {
			return err
		}
		if err = setQuota(tx, "org", space.OrgID, d.s.cfg.DefaultQuota); err != nil {
			return err
		}
		if err = setQuota(tx, "user", userQuotaID(space.ProjectID, a.subject), d.s.cfg.DefaultQuota); err != nil {
			return err
		}
		return d.s.audit(tx, a.subject, "workspace.create", space.ProjectID)
	})
	if err != nil {
		return err
	}
	write(w, 201, space)
	return nil
}
