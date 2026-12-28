package websso

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"log"
	"os"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxStoreBytes = 32 << 20

var errStore = errors.New("session store unavailable")

// Persist only the browser binding and credentials. Neither bridge IDs nor
// live capabilities survive restart. Control resolves membership on every use.
type storedSession struct {
	ID, CSRF, Token, Refresh, PendingID                      string
	Identity                                                 Identity
	Name, Username, Email, Picture                           string
	Created, LastActive, AbsoluteExpires, Expires, IDExpires time.Time
}

type sessionStore struct {
	dir  *os.File
	name string
	aead cipher.AEAD
	aad  []byte
}

func (st *sessionStore) close() { _ = st.dir.Close() }

func (s *Server) loadSessions() error {
	c := s.cfg
	if c.SessionStorePath == "" && c.SessionStoreKeyFile == "" {
		return nil
	}
	if c.SessionStorePath == "" || c.SessionStoreKeyFile == "" || c.SessionStorePath == c.SessionStoreKeyFile {
		return errors.New("session store requires separate snapshot and key paths")
	}
	st, key, sealed, err := openStore(c.SessionStorePath, c.SessionStoreKeyFile)
	if err != nil {
		return errStore
	}
	defer func() {
		if s.store == nil {
			st.close()
		}
	}()
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return errStore
	}
	st.aead, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return errStore
	}
	st.aad, _ = json.Marshal([]string{"hybridbox-web-session-v1", c.PublicOrigin, c.Issuer, c.ClientID, c.ControlURL})
	if sealed != nil {
		raw, err := st.aead.Open(nil, nil, sealed, st.aad)
		if err != nil {
			return errors.New("session store authentication failed")
		}
		var rows []storedSession
		if json.Unmarshal(raw, &rows) != nil || len(rows) > maxSessions {
			return errStore
		}
		now := s.now()
		for _, row := range rows {
			if len(row.ID) != 43 || len(row.CSRF) != 43 || row.Identity.Subject == "" || !protocol.ValidID(row.Identity.Project) ||
				row.Token == "" || len(row.Token) > maxTokenBytes || len(row.Refresh) > maxTokenBytes || len(row.PendingID) > maxTokenBytes || s.sessions[row.ID] != nil {
				return errStore
			}
			// A tighter policy takes effect on restart. Loosening policy
			// cannot revive a session which has already expired.
			absolute := row.AbsoluteExpires
			if limit := row.Created.Add(time.Duration(c.SessionTTLSeconds) * time.Second); limit.Before(absolute) {
				absolute = limit
			}
			if c.DisableOfflineAccess {
				row.Refresh, row.PendingID = "", ""
			}
			if row.Refresh == "" && row.IDExpires.Before(absolute) {
				absolute = row.IDExpires
			}
			end := s.deadline(row.LastActive, absolute)
			if row.Expires.Before(end) {
				end = row.Expires
			}
			if !now.Before(end) {
				continue
			}
			s.sessions[row.ID] = &session{id: row.ID, csrf: row.CSRF, token: row.Token, refreshToken: row.Refresh, pendingID: row.PendingID,
				bridgeID: random(), idExpires: row.IDExpires, identity: row.Identity,
				created: row.Created, lastActive: row.LastActive, absoluteExpires: absolute, expires: end,
				profile: displayProfile{row.Name, row.Username, row.Email, s.profilePicture(row.Picture)}}
		}
	}
	for _, old := range s.sessionVictims(nil, "") {
		delete(s.sessions, old.id)
	}
	s.store = st
	// Prove writability before accepting logins and purge expired entries.
	if err := s.saveSessions(); err != nil {
		s.store = nil
		return err
	}
	return nil
}

// Caller holds Server.mu (or is initializing the server). The small bounded
// snapshot is serialized with mutations, so a delayed write cannot undo logout.
func (s *Server) saveSessions() error {
	st := s.store
	if st == nil {
		return nil
	}
	rows := make([]storedSession, 0, len(s.sessions))
	for _, v := range s.sessions {
		rows = append(rows, storedSession{
			ID: v.id, CSRF: v.csrf, Token: v.token, Refresh: v.refreshToken, PendingID: v.pendingID,
			Identity: v.identity, Name: v.profile.name, Username: v.profile.username, Email: v.profile.email, Picture: v.profile.picture,
			Created: v.created, LastActive: v.lastActive, AbsoluteExpires: v.absoluteExpires, Expires: v.expires, IDExpires: v.idExpires,
		})
	}
	raw, err := json.Marshal(rows)
	if err == nil && len(rows) <= maxSessions && len(raw)+st.aead.Overhead() <= maxStoreBytes {
		if st.write(st.aead.Seal(nil, nil, raw, st.aad)) == nil {
			return nil
		}
	}
	log.Print("websso: session snapshot write failed")
	return errStore
}

// Losing a stale snapshot is safer than resurrecting a revoked session or
// replaying a one-use refresh grant. Preserve other sessions in memory.
func (s *Server) commitBinding() error {
	if err := s.saveSessions(); err != nil {
		if s.store.discard() != nil {
			log.Print("websso: failed to invalidate stale session snapshot")
		}
		return err
	}
	return nil
}
