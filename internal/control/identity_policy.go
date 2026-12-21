package control

import (
	"context"
	"sync/atomic"
	"time"
)

const identityPolicyTTL = 10 * time.Second
const identityPolicyRefreshInterval = 2 * time.Second

// This projection answers project membership only. Resource ownership, device
// status and connection grants retain their existing authoritative checks.
// Published maps are immutable and never contain tokens or credentials.
type membershipSnapshot struct {
	roles     map[string]string
	expiresAt time.Time
}

type identityPolicy struct {
	snapshot atomic.Pointer[membershipSnapshot]
	closed   atomic.Bool
	cancel   context.CancelFunc
	done     chan struct{}
}

func (p *identityPolicy) invalidate() { p.snapshot.Store(nil) }

func (p *identityPolicy) role(subject string) (string, error) {
	snapshot := p.snapshot.Load()
	if p.closed.Load() || snapshot == nil || !time.Now().Before(snapshot.expiresAt) {
		return "", databaseUnavailable()
	}
	return snapshot.roles[subject], nil
}

func (s *Server) startIdentityPolicy(parent context.Context) error {
	if err := s.refreshIdentityPolicy(parent, time.Now()); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	s.identityPolicy.cancel = cancel
	s.identityPolicy.done = make(chan struct{})
	go func() {
		defer close(s.identityPolicy.done)
		ticker := time.NewTicker(identityPolicyRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// The lease includes time spent waiting for the business mutex.
				_ = s.refreshIdentityPolicy(ctx, time.Now())
			}
		}
	}()
	return nil
}

func (s *Server) stopIdentityPolicyRefresh() {
	if s.identityPolicy.cancel != nil {
		s.identityPolicy.cancel()
		<-s.identityPolicy.done
	}
}

func (s *Server) refreshIdentityPolicy(ctx context.Context, started time.Time) error {
	if err := s.mu.LockContext(ctx); err != nil {
		s.identityPolicy.invalidate()
		return err
	}
	defer s.mu.Unlock()
	return s.loadIdentityPolicy(ctx, started)
}

// Caller holds the business mutex: the pinned writer and revocation transaction
// are never read concurrently. A failed/uncertain write is reconciled by a new
// authoritative read, never by replaying the write or restoring an old allow.
func (s *Server) loadIdentityPolicy(ctx context.Context, started time.Time) (err error) {
	defer func() {
		if err != nil {
			s.identityPolicy.invalidate()
		}
	}()
	if err = ctx.Err(); err != nil {
		return err
	}
	if s.identityPolicy.closed.Load() || !time.Now().Before(started.Add(identityPolicyTTL)) {
		return databaseUnavailable()
	}
	roles := make(map[string]string, len(s.cfg.Members))
	for subject, role := range s.cfg.Members {
		roles[subject] = role
	}
	// Revocation values historically used both booleans and strings. Existence
	// is authoritative, so select IDs rather than decoding the stored JSON.
	rows, err := s.store.db.Query("SELECT id FROM objects WHERE kind='revoked-member'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var subject string
		if err = rows.Scan(&subject); err != nil {
			return err
		}
		delete(roles, subject)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if s.identityPolicy.closed.Load() || !time.Now().Before(started.Add(identityPolicyTTL)) {
		return databaseUnavailable()
	}
	s.identityPolicy.snapshot.Store(&membershipSnapshot{roles: roles, expiresAt: started.Add(identityPolicyTTL)})
	return nil
}

func (s *Server) authorizePolicyIdentity(a *actor) error {
	role, err := s.identityPolicy.role(a.subject)
	if err != nil {
		return err
	}
	if role == "" {
		return fail(403, "forbidden", "project membership required")
	}
	a.role = role
	return nil
}
