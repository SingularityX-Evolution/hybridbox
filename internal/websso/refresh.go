package websso

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const maxTokenBytes = 16384

var errRefreshUnavailable = errors.New("OIDC refresh unavailable")

func (s *Server) deadline(last, absolute time.Time) time.Time {
	if idle := s.cfg.SessionIdleTTLSeconds; idle > 0 {
		if end := last.Add(time.Duration(idle) * time.Second); end.Before(absolute) {
			return end
		}
	}
	return absolute
}

func (s *Server) sessionCookie(w http.ResponseWriter, id string, expires time.Time) {
	age := (expires.Sub(s.now()) + time.Second - 1) / time.Second
	cookie(w, sessionCookie, id, max(1, int(age)))
}

// Only successful console membership checks count as activity. Coalesce
// polling writes, and never move the absolute deadline established at login.
func (s *Server) slideSession(w http.ResponseWriter, v *session) {
	idle := time.Duration(s.cfg.SessionIdleTTLSeconds) * time.Second
	if idle == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.sessions[v.id] != v || !now.Before(v.expires) || !v.expires.Before(v.absoluteExpires) ||
		now.Sub(v.lastActive) < min(time.Minute, idle/10) {
		return
	}
	last, end := v.lastActive, v.expires
	v.lastActive, v.expires = now, s.deadline(now, v.absoluteExpires)
	if s.saveSessions() != nil {
		v.lastActive, v.expires = last, end
		return
	}
	s.sessionCookie(w, v.id, v.expires)
}

func (s *Server) expiry(v *session) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return v.expires
}

func (s *Server) token(v *session) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return v.token
}

// Caller holds Server.mu. An unexpired ID token remains usable through a
// temporary outage. Never send expired credentials to control or the bridge.
func (s *Server) tokenState(v *session) (string, bool, error) {
	now := s.now()
	if s.closing {
		return "", false, errRefreshUnavailable
	}
	if s.sessions[v.id] != v || !now.Before(v.expires) {
		return "", false, errDenied
	}
	if v.refreshToken == "" {
		return v.token, false, nil // deadline already capped at ID expiry
	}
	if !now.Before(v.retryAfter) && (v.pendingID != "" || v.idExpires.Sub(now) <= 5*time.Minute) {
		return "", true, nil
	}
	if !now.Before(v.idExpires) {
		return "", false, errRefreshUnavailable
	}
	return v.token, false, nil
}

type streamToken func(context.Context) (string, error)

func (s *Server) streamToken(v *session) streamToken {
	return func(ctx context.Context) (string, error) { return s.sessionToken(ctx, v) }
}

func (s *Server) sessionToken(ctx context.Context, v *session) (string, error) {
	s.mu.Lock()
	token, due, err := s.tokenState(v)
	s.mu.Unlock()
	if !due {
		return token, err
	}
	// A tab closing must not interrupt a rotation already accepted by Dex.
	// Each caller can still stop waiting on its own deadline.
	result := v.refresh.DoChan("refresh", func() (any, error) {
		s.mu.Lock()
		token, due, err := s.tokenState(v)
		if !due {
			s.mu.Unlock()
			return token, err
		}
		s.refreshes.Add(1)
		refresh, pending, sub := v.refreshToken, v.pendingID, v.identity.Subject
		s.mu.Unlock()
		defer s.refreshes.Done()
		return s.rotate(v, refresh, pending, sub)
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	}
}

func (s *Server) rotate(v *session, refresh, raw, subject string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ctx = oidc.ClientContext(ctx, s.oidcClient)
	if raw == "" {
		next, err := s.refreshOAuth.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh}).Token()
		if err != nil {
			var failure *oauth2.RetrieveError
			if errors.As(err, &failure) && (failure.ErrorCode == "invalid_grant" ||
				failure.Response != nil && (failure.Response.StatusCode == 400 || failure.Response.StatusCode == 401)) {
				s.remove(v.id)
				return "", errDenied
			}
			return s.retryRefresh(v, "", "")
		}
		raw, _ = next.Extra("id_token").(string)
		if next.RefreshToken != "" {
			refresh = next.RefreshToken
		}
	}
	if raw == "" || len(raw) > maxTokenBytes || len(refresh) > maxTokenBytes {
		s.remove(v.id)
		return "", errDenied
	}
	id, err := s.verifier.Verify(ctx, raw)
	// go-oidc formats (rather than wraps) remote JWKS errors. Hold the
	// response for re-verification, never replay the consumed grant or use
	// the candidate as a bearer before signature and claim verification.
	if err != nil && (ctx.Err() != nil || strings.HasPrefix(err.Error(), "failed to verify signature: fetching keys ")) {
		return s.retryRefresh(v, raw, refresh)
	}
	if err != nil || id.Subject == "" || id.Subject != subject || !s.now().Before(id.Expiry) {
		s.remove(v.id)
		return "", errDenied
	}
	s.mu.Lock()
	now := s.now()
	if s.sessions[v.id] != v || !now.Before(v.expires) || v.identity.Subject != subject {
		s.mu.Unlock()
		return "", errDenied
	}
	// The Python bridge deliberately pins one bearer to each internal ID.
	// Switch both atomically. An expired/tombstoned ID cannot affect its successor.
	old := v.bridgeID
	v.bridgeID, v.token, v.idExpires = random(), raw, id.Expiry
	v.refreshToken, v.pendingID, v.profile = refresh, "", s.verifiedProfile(id)
	// Avoid refreshing on every poll for providers with very short lifetimes.
	v.retryAfter = now.Add(min(30*time.Second, id.Expiry.Sub(now)/2))
	err = s.commitBinding()
	s.mu.Unlock()
	// Do not let a slow proxy call stall refresh, terminal checks or shutdown.
	// The bridge ID is already retired, but its in-flight calls may still
	// need the previous CLI config until they drain.
	if old != "" {
		s.retiring.Add(1)
		go func() {
			defer s.retiring.Done()
			v.active.Lock()
			v.active.Unlock()
			s.closeBackend(old)
		}()
	}
	if err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) retryRefresh(v *session, pending, refresh string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.sessions[v.id] != v || !now.Before(v.expires) {
		return "", errDenied
	}
	v.retryAfter = now.Add(5 * time.Second)
	if pending != "" && pending != v.pendingID {
		v.pendingID, v.refreshToken = pending, refresh
		if err := s.commitBinding(); err != nil {
			return "", err
		}
	}
	if now.Before(v.idExpires) {
		return v.token, nil
	}
	return "", errRefreshUnavailable
}
