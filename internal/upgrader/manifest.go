// Package upgrader implements the offline-authorized, single-installation
// update protocol. Only the offline installer can supply the initial root.
package upgrader

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

const (
	Format      = 2
	maxMetadata = 512 << 10
	maxImage    = 256 << 20
)

var (
	errMetadata = errors.New("invalid or expired upgrade metadata")
	errTrust    = errors.New("offline signature policy not satisfied")
	errReplay   = errors.New("release rejected by local upgrade policy")
	revision    = regexp.MustCompile("^[a-f0-9]{40}$")
)

func sum(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }
func isDigest(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil && s == strings.ToLower(s)
}

// All v2 object names are lowercase ASCII. Reject case aliases too:
// encoding/json's DisallowUnknownFields alone accepts case-folded keys.
func strict(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > maxMetadata || !utf8.Valid(raw) {
		return errMetadata
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 16 {
			return errMetadata
		}
		t, e := d.Token()
		if e != nil || t == nil {
			return errMetadata
		}
		delim, group := t.(json.Delim)
		if !group {
			return nil
		}
		keys := map[string]bool{}
		for d.More() {
			if delim == '{' {
				k, e := d.Token()
				key, ok := k.(string)
				if e != nil || !ok || keys[key] || strings.ToLower(key) != key {
					return errMetadata
				}
				for _, c := range key {
					if c != '_' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
						return errMetadata
					}
				}
				keys[key] = true
			}
			if walk(depth+1) != nil {
				return errMetadata
			}
		}
		_, e = d.Token()
		return e
	}
	if walk(0) != nil {
		return errMetadata
	}
	if _, err := d.Token(); err != io.EOF {
		return errMetadata
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return errMetadata
	}
	return nil
}

type Signature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}
type Envelope struct {
	Signed     json.RawMessage `json:"signed"`
	Signatures []Signature     `json:"signatures"`
}
type Keys struct {
	Threshold int      `json:"threshold"`
	Public    []string `json:"public"`
}
type Root struct {
	Type       string    `json:"type"`
	Version    uint64    `json:"version"`
	Expires    time.Time `json:"expires"`
	Root       Keys      `json:"root"`
	User       Keys      `json:"user"`
	Privileged Keys      `json:"privileged"`
	Security   Keys      `json:"security"`
}

func (r Root) valid() bool {
	if r.Type != "root-v2" || r.Version == 0 || r.Root.Threshold < 2 || r.Privileged.Threshold < 2 || r.Expires.IsZero() {
		return false
	}
	seen := map[string]bool{}
	for _, role := range []Keys{r.Root, r.User, r.Privileged, r.Security} {
		if role.Threshold < 1 || role.Threshold > len(role.Public) || len(role.Public) > 16 {
			return false
		}
		for _, pub := range role.Public {
			if !isDigest(pub) || seen[pub] {
				return false
			}
			seen[pub] = true
		}
	}
	return true
}

// Verify exact embedded UTF-8 bytes, never a re-serialized interpretation.
// A rotation is a single envelope signed by the union of two root sets.
func (e Envelope) verify(roles ...Keys) error {
	authorized := map[string]ed25519.PublicKey{}
	for _, role := range roles {
		for _, p := range role.Public {
			key, _ := hex.DecodeString(p)
			authorized[sum(key)] = key
		}
	}
	if len(e.Signatures) > len(authorized) {
		return errTrust
	}
	votes := map[string]bool{}
	msg := append([]byte("hybridbox-update-v2\x00"), e.Signed...)
	for _, sig := range e.Signatures {
		pub, ok := authorized[sig.KeyID]
		proof, err := hex.DecodeString(sig.Sig)
		if !ok || votes[sig.KeyID] || err != nil || !ed25519.Verify(pub, msg, proof) {
			return errTrust
		}
		votes[sig.KeyID] = true
	}
	for _, role := range roles {
		n := 0
		for _, p := range role.Public {
			key, _ := hex.DecodeString(p)
			if votes[sum(key)] {
				n++
			}
		}
		if n < role.Threshold {
			return errTrust
		}
	}
	return nil
}

type Target struct {
	Product string `json:"product"`
	Channel string `json:"channel"`
	Scope   string `json:"scope"`
	Role    string `json:"role"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

func (t Target) valid() bool {
	if t.Product != "hybridbox" || t.Channel == "" || len(t.Channel) > 64 || (t.Scope != "user" && t.Scope != "root") {
		return false
	}
	switch t.Role {
	case "cli", "daemon", "agent":
	case "host_helper", "guest_helper":
		if t.Scope != "root" {
			return false
		}
	default:
		return false
	}
	switch t.OS + "/" + t.Arch {
	case "darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64":
		return true
	}
	return false
}

type Asset struct {
	Name   string `json:"name"`
	Format string `json:"format"`
	Size   int64  `json:"size"`
	Digest string `json:"sha256"`
}

func (a Asset) valid(t Target) bool {
	// One raw image per role and platform. No manifest-supplied paths.
	return a.Name == t.Role+"-"+t.OS+"-"+t.Arch && a.Format == "raw" && a.Size > 0 && a.Size <= maxImage && isDigest(a.Digest)
}

type Header struct {
	Type        string    `json:"type"`
	RootVersion uint64    `json:"root_version"`
	Target      Target    `json:"target"`
	Seq         uint64    `json:"release_seq"`
	Issued      time.Time `json:"issued"`
	Expires     time.Time `json:"expires"`
}

func (h Header) valid(kind string, t Target, r Root, now time.Time) bool {
	return h.Type == kind+"-v2" && h.RootVersion == r.Version && h.Target == t && h.Seq > 0 && !h.Issued.IsZero() && !now.Before(h.Issued) && now.Before(h.Expires)
}

type Manifest struct {
	Header
	Version     string  `json:"version"`
	Revision    string  `json:"revision"`
	StateFormat int     `json:"state_format"`
	Assets      []Asset `json:"assets"`
}
type Advisory struct {
	SecurityFix bool `json:"security_fix,omitempty"`
	Header
	TargetsDigest string   `json:"targets_sha256"`
	Revoked       []string `json:"revoked"`
}
type Bundle struct {
	Roots    []Envelope `json:"roots"`
	Targets  Envelope   `json:"targets"`
	Security Envelope   `json:"security"`
}

func canonical(v string) bool { return semver.IsValid(v) && semver.Canonical(v) == v }

// Verify never treats the bundle as a source of bootstrap keys. The returned
// root must be persisted with the ledger before using a newly accepted plan.
func Verify(raw []byte, pin Root, t Target, now time.Time) (Root, Manifest, Advisory, error) {
	return verifyBundle(raw, pin, t, now, false)
}
func verifyBundle(raw []byte, pin Root, t Target, now time.Time, resume bool) (Root, Manifest, Advisory, error) {
	var b Bundle
	var m Manifest
	var a Advisory
	bad := func(err error) (Root, Manifest, Advisory, error) { return Root{}, Manifest{}, Advisory{}, err }
	if !pin.valid() || !now.Before(pin.Expires) || !t.valid() || strict(raw, &b) != nil || len(b.Roots) > 32 {
		return bad(errMetadata)
	}
	// A byte-identical retry already persisted the terminal root.
	if resume {
		b.Roots = nil
	}
	for _, env := range b.Roots {
		var next Root
		if strict(env.Signed, &next) != nil || !next.valid() || next.Version != pin.Version+1 || !now.Before(next.Expires) {
			return bad(errMetadata)
		}
		if err := env.verify(pin.Root, next.Root); err != nil {
			return bad(err)
		}
		pin = next
	}
	if !now.Before(pin.Expires) || strict(b.Targets.Signed, &m) != nil || strict(b.Security.Signed, &a) != nil ||
		!m.Header.valid("targets", t, pin, now) || !a.Header.valid("security", t, pin, now) || a.Seq != m.Seq || a.TargetsDigest != sum(b.Targets.Signed) ||
		!canonical(m.Version) || !revision.MatchString(m.Revision) || m.StateFormat != Format || len(m.Assets) != 1 || !m.Assets[0].valid(t) ||
		a.Revoked == nil || !uniqueDigests(a.Revoked) {
		return bad(errMetadata)
	}
	role := pin.User
	if t.Scope == "root" {
		role = pin.Privileged
	}
	if b.Targets.verify(role) != nil || b.Security.verify(pin.Security) != nil {
		return bad(errTrust)
	}
	return pin, m, a, nil
}
func uniqueDigests(list []string) bool {
	if len(list) > 1024 {
		return false
	}
	seen := make(map[string]bool)
	for _, d := range list {
		if !isDigest(d) || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}
