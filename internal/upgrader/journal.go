package upgrader

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"time"

	"golang.org/x/mod/semver"
)

type Phase string

const (
	Idle           Phase = "Idle"
	Downloading    Phase = "Downloading"
	Verifying      Phase = "Verifying"
	Preflight      Phase = "Preflight"
	Staged         Phase = "Staged"
	Draining       Phase = "Draining"
	Swapping       Phase = "Swapping"
	Restarting     Phase = "Restarting"
	HealthCommit   Phase = "HealthCommit"
	Committed      Phase = "Committed"
	AutoRollback   Phase = "AutoRollback"
	RolledBack     Phase = "RolledBack"
	ManualRecovery Phase = "ManualRecovery"
)

type Release struct {
	Seq      uint64 `json:"seq"`
	Digest   string `json:"digest"`
	Version  string `json:"version"`
	Revision string `json:"revision"`
}

func (m Manifest) release() Release {
	return Release{m.Seq, m.Assets[0].Digest, m.Version, m.Revision}
}
func (r Release) valid() bool {
	return r.Seq != 0 && isDigest(r.Digest) && canonical(r.Version) && revision.MatchString(r.Revision)
}

type Slot struct {
	Release
	Slot string `json:"slot"`
}
type Journal struct {
	Agent         *AgentTransition `json:"agent,omitempty"`
	Phase         Phase            `json:"phase"`
	Attempt       string           `json:"attempt,omitempty"`
	Bundle        string           `json:"bundle,omitempty"`
	Previous      Slot             `json:"previous"`
	OriginalID    string           `json:"original_id,omitempty"`
	Expires       time.Time        `json:"expires"`
	Force         bool             `json:"force,omitempty"`
	Start         Stamp            `json:"start"`
	Deadline      time.Duration    `json:"deadline_ns"`
	Child         Identity         `json:"child"`
	RollbackUsed  bool             `json:"rollback_used"`
	RollbackStart Stamp            `json:"rollback_start"`
}

type State struct {
	Format             int       `json:"format"`
	Origin             string    `json:"origin"`
	Target             Target    `json:"target"`
	TrustedRootVersion uint64    `json:"trusted_root_version"`
	Root               Root      `json:"root"`
	MaxSeenSeq         uint64    `json:"max_seen_seq"`
	Highest            Release   `json:"highest"`
	RollbackFloor      uint64    `json:"rollback_floor"`
	Current            Release   `json:"current"`
	Revoked            []string  `json:"revoked"`
	Frozen             []string  `json:"frozen"`
	LastVerified       time.Time `json:"last_verified"`
	Journal            Journal   `json:"journal"`
}

var ErrRecovery = errors.New("upgrade requires manual recovery")
var ErrPending = errors.New("upgrade transaction already pending")

func (st *State) blocked(digest string) bool {
	return slices.Contains(st.Revoked, digest) || slices.Contains(st.Frozen, digest)
}
func (st *State) valid() bool {
	j := st.Journal
	if !st.Target.userRole() || j.Force && st.Target.Role != "daemon" || st.Format != Format || !validOrigin(st.Origin) || !st.Target.valid() || !st.Root.valid() || st.Root.Version != st.TrustedRootVersion ||
		!st.Current.valid() || !st.Highest.valid() || st.MaxSeenSeq != st.Highest.Seq || st.MaxSeenSeq < st.RollbackFloor || st.RollbackFloor != st.Current.Seq ||
		st.LastVerified.IsZero() || st.Frozen == nil || st.Revoked == nil || !uniqueDigests(st.Revoked) || !uniqueDigests(st.Frozen) {
		return false
	}
	switch j.Phase {
	case Idle:
		return st.Current == st.Highest
	case ManualRecovery:
		return true
	case Downloading, Verifying, Preflight, Staged, Draining, Swapping, Restarting, HealthCommit, Committed, AutoRollback, RolledBack:
	default:
		return false
	}
	if j.Attempt == "" || !isDigest(j.Bundle) || j.Previous.Slot != live+".old" || !j.Previous.valid() || j.OriginalID == "" || j.Expires.IsZero() {
		return false
	}
	if j.Phase == Committed {
		return st.Highest == st.Current && !j.RollbackUsed
	}
	if j.Previous.Release != st.Current || st.Highest.Seq <= st.Current.Seq || st.Highest.Digest == st.Current.Digest || semver.Compare(st.Highest.Version, st.Current.Version) < 0 {
		return false
	}
	if j.Phase == AutoRollback || j.Phase == RolledBack {
		return j.RollbackUsed && j.RollbackStart.valid() && j.Start.valid() && j.Deadline == j.Start.Uptime+Window && slices.Contains(st.Frozen, st.Highest.Digest)
	}
	if j.Phase == HealthCommit && (!j.Child.valid() || j.Child.Digest != st.Highest.Digest) {
		return false
	}
	if j.Phase == Swapping || j.Phase == Restarting || j.Phase == HealthCommit {
		if !j.Start.valid() || j.Deadline != j.Start.Uptime+Window {
			return false
		}
	}
	return !j.RollbackUsed
}

// Journal, watermarks and root advance in one durable replace. The checksum
// detects torn/corrupt storage; local permissions protect against tampering.
type record struct {
	State State  `json:"state"`
	Sum   string `json:"checksum"`
}

func (s *StateStore) save(st *State) error {
	if !st.valid() {
		return ErrRecovery
	}
	raw, e := json.Marshal(st)
	if e != nil {
		return e
	}
	b, e := json.Marshal(record{*st, sum(raw)})
	if e != nil {
		return e
	}
	return s.atomic("ledger.json", b)
}
func (s *StateStore) Load() (State, error) {
	b, e := s.read("ledger.json")
	var r record
	if e != nil || strict(b, &r) != nil || !r.State.valid() {
		return State{}, ErrRecovery
	}
	raw, e := json.Marshal(r.State)
	if e != nil || sum(raw) != r.Sum {
		return State{}, ErrRecovery
	}
	return r.State, nil
}

// Reject a stale in-memory snapshot even if a caller retained it across
// lock releases or an earlier transaction completed with the same digest.
func (s *StateStore) current(st *State) bool {
	disk, e := s.Load()
	if e != nil {
		return false
	}
	a, e := json.Marshal(st)
	if e != nil {
		return false
	}
	b, e := json.Marshal(disk)
	return e == nil && bytes.Equal(a, b)
}

// Only explicit, offline enrollment of an existing protected image. The
// owner pins the entire installation document via an independent channel.
// Never call this from recovery, a download or on Load failure.
type Enrollment struct {
	Root    Root            `json:"root"`
	Target  Target          `json:"target"`
	Origin  string          `json:"origin"`
	Initial json.RawMessage `json:"initial"`
}

func (s *StateStore) Enroll(pin string, t Target, now time.Time) error {
	if !t.userRole() {
		return errTrust
	}
	if _, e := s.read("ledger.json"); !errors.Is(e, os.ErrNotExist) {
		return ErrRecovery
	}
	b, e := s.read("enroll.json")
	var in Enrollment
	if e != nil || !isDigest(pin) || sum(b) != pin || strict(b, &in) != nil || in.Target != t || !validOrigin(in.Origin) {
		return errTrust
	}
	root, m, a, e := Verify(in.Initial, in.Root, t, now)
	if e != nil {
		return e
	}
	r := m.release()
	if slices.Contains(a.Revoked, r.Digest) || s.check(live, r.Digest) != nil {
		return errTrust
	}
	st := State{Format: Format, Origin: in.Origin, Target: t, TrustedRootVersion: root.Version, Root: root, MaxSeenSeq: r.Seq, Highest: r, RollbackFloor: r.Seq, Current: r, Revoked: a.Revoked, Frozen: []string{}, LastVerified: now, Journal: Journal{Phase: Idle}}
	marker, e := s.file("enrolled", os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return ErrRecovery
	}
	if e = marker.Sync(); marker.Close() != nil || e != nil {
		return ErrRecovery
	}
	return s.save(&st)
}

func (st *State) accept(r Release) error {
	if !r.valid() || st.blocked(r.Digest) || st.blocked(st.Current.Digest) || r.Seq < st.RollbackFloor || r.Seq < st.MaxSeenSeq ||
		semver.Compare(r.Version, st.Current.Version) < 0 || semver.Compare(r.Version, st.Highest.Version) < 0 {
		return errReplay
	}
	if r.Seq == st.MaxSeenSeq {
		if r != st.Highest {
			return errReplay
		}
		if r == st.Current {
			return nil
		}
		return ErrPending
	}
	if r.Digest == st.Current.Digest {
		return errReplay
	}
	return nil
}

func (s *StateStore) phase(st *State, p Phase) error {
	st.Journal.Phase = p
	return s.save(st)
}

// Must hold the transaction lock. Only a byte-identical interrupted staging
// transaction can resume at the same sequence.
func (s *StateStore) plan(st *State, raw []byte, now time.Time, force bool) (Manifest, error) {
	var empty Manifest
	j := st.Journal
	if !s.current(st) {
		return empty, ErrRecovery
	}
	if now.Before(st.LastVerified) {
		return empty, errMetadata
	}
	if j.Phase == ManualRecovery || j.Phase == Draining && j.Agent != nil {
		return empty, ErrRecovery
	}
	localDrain := j.Phase == Draining && st.Target.Role != "daemon"
	resume := localDrain || j.Phase == Downloading || j.Phase == Verifying || j.Phase == Preflight || j.Phase == Staged
	if !resume && j.Phase != Draining && j.Phase != Idle && j.Phase != RolledBack && j.Phase != Committed {
		return empty, ErrPending
	}
	// A resumed plan may include the chain already consumed before Downloading.
	// Reverify just the envelopes under the now-pinned terminal root.
	sameBundle := sum(raw) == j.Bundle
	root, m, a, e := verifyBundle(raw, st.Root, st.Target, now, resume && sameBundle)
	if e != nil {
		return empty, e
	}
	r := m.release()
	// A fresh advisory for the exact pending release can revoke it
	// or rotate trust, but it cannot authorize a same-sequence replacement.
	e = st.accept(r)
	pending := e == ErrPending
	if e != nil && !(pending && (localDrain || resume && sameBundle)) {
		return empty, e
	}
	im, e := s.inspect(live)
	if e != nil || im.Digest != st.Current.Digest {
		return empty, ErrRecovery
	}
	if j.Phase == Committed || j.Phase == RolledBack {
		if e = s.Cleanup(st); e != nil {
			return empty, e
		}
	}
	st.Root, st.TrustedRootVersion, st.LastVerified = root, root.Version, now
	for _, d := range a.Revoked {
		if !slices.Contains(st.Revoked, d) {
			st.Revoked = append(st.Revoked, d)
		}
	}
	if r == st.Current {
		if st.blocked(st.Current.Digest) {
			return empty, s.Manual(st)
		}
		return empty, s.save(st)
	}
	if r.Seq > st.MaxSeenSeq {
		expires := m.Expires
		for _, other := range []time.Time{a.Expires, root.Expires} {
			if other.Before(expires) {
				expires = other
			}
		}
		st.Highest, st.MaxSeenSeq = r, r.Seq
		st.Journal = Journal{Attempt: rand.Text(), Bundle: sum(raw), Previous: Slot{st.Current, live + ".old"}, OriginalID: im.ID, Expires: expires}
	}
	if st.blocked(st.Current.Digest) {
		return empty, s.Manual(st)
	}
	if st.blocked(r.Digest) {
		if e = s.phase(st, Downloading); e != nil {
			return empty, e
		}
		return empty, errReplay
	}
	if localDrain && pending {
		// Persist authenticated changes to trust even if the bundle has
		// changed and the transaction cannot proceed at this sequence.
		if e = s.save(st); e != nil {
			return empty, e
		}
		if !sameBundle {
			return empty, errReplay
		}
		// Reuse the exact, already preflighted image only after revalidating
		// signatures, expiry, revocations, and the persisted image identities.
		return empty, s.CanSwitch(st, now)
	}
	st.Journal.Force = force
	return m, s.phase(st, Downloading)
}

type SelfTest func(context.Context, string, Release) error

// Prepare never replaces the active path. The stable supervisor consumes
// Draining only after it owns both the lifetime and transaction locks.
func (s *StateStore) Prepare(ctx context.Context, st *State, opts DownloadOptions, force bool, test SelfTest) error {
	raw, e := s.read("release.json")
	if e != nil {
		return e
	}
	m, e := s.plan(st, raw, time.Now(), force)
	if e != nil || m.Seq == 0 {
		return e
	}
	if e = s.download(ctx, st.Origin, m.Assets[0], opts); e != nil {
		return e
	}
	if e = s.phase(st, Verifying); e != nil {
		return e
	}
	if e = s.discard(live + ".new"); e != nil {
		return e
	}
	if e = s.copyImage("download.part", live+".new", st.Highest.Digest); e != nil {
		return e
	}
	if e = s.phase(st, Preflight); e != nil {
		return e
	}
	if e = test(ctx, s.StagedPath(), st.Highest); e != nil {
		return e
	}
	if e = s.phase(st, Staged); e != nil {
		return e
	}
	return s.phase(st, Draining)
}

func (s *StateStore) copyImage(source, dest, digest string) error {
	in, e := s.file(source, os.O_RDONLY)
	if e != nil {
		return e
	}
	defer in.Close()
	tmp := ".image-" + rand.Text()
	out, e := s.file(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return e
	}
	defer s.remove(tmp)
	n, e := io.Copy(out, io.LimitReader(in, maxImage+1))
	if e == nil {
		e = out.Sync()
	}
	if ce := out.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if n > maxImage || s.check(tmp, digest) != nil {
		return errIntegrity
	}
	f, e := s.file(tmp, os.O_RDWR)
	if e != nil {
		return e
	}
	if e = f.Chmod(0700); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return s.move(tmp, dest, false)
}

func (s *StateStore) ForcePending(st *State) error {
	if st.Target.Role != "daemon" || s.CanSwitch(st, time.Now()) != nil {
		return ErrPending
	}
	st.Journal.Force = true
	return s.save(st)
}
