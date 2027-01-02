package upgrader

import (
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Both steps are same-volume, no-replace renames. In particular, never
// delete an arbitrary .old to make room for another transaction.
func doubleRename(move func(string, string, bool) error, current, backup, next string) error {
	if e := move(current, backup, false); e != nil {
		return e
	}
	if e := move(next, current, false); e != nil {
		return errors.Join(e, move(backup, current, false))
	}
	return nil
}

func (s *StateStore) CanSwitch(st *State, now time.Time) error {
	j := st.Journal
	if !s.current(st) || !st.valid() || j.Phase != Draining || now.Before(st.LastVerified) || !now.Before(j.Expires) || st.blocked(st.Highest.Digest) || st.blocked(st.Current.Digest) {
		return errReplay
	}
	before, e := s.inspect(live)
	if e != nil || before != (image{st.Current.Digest, j.OriginalID}) || s.check(live+".new", st.Highest.Digest) != nil {
		return ErrRecovery
	}
	for _, suffix := range []string{".old", ".failed"} {
		if im, e := s.inspect(live + suffix); e != nil || im != (image{}) {
			return ErrRecovery
		}
	}
	// A staged release may have spent minutes staging since it authenticated this
	// bundle. Never publish it if the operator has withdrawn or replaced it.
	if st.Target.Role != "daemon" {
		raw, e := s.read("release.json")
		if e != nil || sum(raw) != j.Bundle {
			return errReplay
		}
	}
	return nil
}

// Caller has acquired the drain barrier, stopped the previous child, and
// holds the installation lock. Persist the budget before the first rename.
func (s *StateStore) Switch(st *State, clock func() (Stamp, error), now time.Time) error {
	return s.guarded(st, func() error { return s.switchImage(st, clock, now) })
}

func (s *StateStore) guarded(st *State, run func() error) error {
	if st.Target.Role != "agent" || st.Target.OS != "darwin" {
		return run()
	}
	if s.AgentGuard == nil {
		var report protocol.RollbackReport
		report.Block("agent", "control_unverified")
		return report.Err()
	}
	return s.AgentGuard(run)
}

func (s *StateStore) switchImage(st *State, clock func() (Stamp, error), now time.Time) error {
	if st.Target.Role == "agent" && (st.Journal.Agent == nil || st.Journal.Agent.Old.AttemptID != st.Journal.Attempt) {
		return ErrRecovery
	}
	if e := s.CanSwitch(st, now); e != nil {
		return e
	}
	start, e := clock()
	if e != nil || !start.valid() {
		return ErrRecovery
	}
	st.Journal.Start, st.Journal.Deadline = start, start.Uptime+Window
	if e = s.phase(st, Swapping); e != nil {
		return e
	}
	if e = s.publish(&st.Journal); e != nil {
		return e
	}
	if e = s.check(live, st.Highest.Digest); e != nil {
		return e
	}
	return s.phase(st, Restarting)
}

type recovery int

const (
	ambiguous recovery = iota
	untouched
	gap
	replaced
)

// A missing file is distinct from an unreadable/unsafe one. A Windows
// backup must still be the exact NTFS file recorded before the first move.
func reconcile(j Journal, want string, current, old, staged image, oldOK bool) recovery {
	if staged.Digest != "" && staged.Digest != want {
		return ambiguous
	}
	if old.Digest != "" && !oldOK {
		return ambiguous
	}
	switch {
	case current == (image{j.Previous.Digest, j.OriginalID}):
		return untouched
	case oldOK && current == (image{}) && staged.Digest == want:
		return gap
	case oldOK && current.Digest == want && staged == (image{}):
		return replaced
	}
	return ambiguous
}

// Called only after stopping the candidate. A supervisor crash invalidates
// its private health channel. Never grant a second 60-second candidate run.
func (s *StateStore) Rollback(st *State, now Stamp) error {
	return s.guarded(st, func() error { return s.rollback(st, now) })
}

func (s *StateStore) rollback(st *State, now Stamp) error {
	j := &st.Journal
	if !s.current(st) {
		return ErrRecovery
	}
	if j.Phase == AutoRollback {
		return s.Manual(st)
	}
	// Release may have succeeded just before the supervisor crashed or
	// the bundle expired. Recover the untouched previous file under a new
	// lease, never start a second candidate or re-use the old identity.
	if j.Phase == Draining && st.Target.Role == "agent" && j.Agent != nil && now.valid() {
		j.Start, j.Deadline = now, now.Uptime+Window
		j.Phase = Swapping
	}
	if j.RollbackUsed || (j.Phase != Swapping && j.Phase != Restarting && j.Phase != HealthCommit) {
		return errReplay
	}
	if !st.valid() || !now.valid() || j.Previous.Release != st.Current || st.blocked(st.Current.Digest) {
		return s.Manual(st)
	}
	current, e1 := s.inspect(live)
	old, e2 := s.inspect(live + ".old")
	staged, e3 := s.inspect(live + ".new")
	action := reconcile(*j, st.Highest.Digest, current, old, staged, s.oldMatches(old, j))
	if e1 != nil || e2 != nil || e3 != nil || action == ambiguous {
		return s.Manual(st)
	}
	// Burn authorization and quarantine atomically BEFORE any rollback move.
	j.RollbackUsed = true
	j.Child = Identity{}
	st.Frozen = append(st.Frozen, st.Highest.Digest)
	j.RollbackStart = now
	if e := s.phase(st, AutoRollback); e != nil {
		return e
	}
	var e error
	switch action {
	case gap:
		e = s.move(live+".old", live, false)
	case replaced:
		e = s.restore(j)
	}
	if e != nil || s.check(live, j.Previous.Digest) != nil {
		return s.Manual(st)
	}
	return nil
}

// Only the next stable launch or subsequent preparation can remove a
// terminal transaction's exact orphan. Locked images defer a new upgrade.
func (s *StateStore) Cleanup(st *State) error {
	j := st.Journal
	if j.Phase != Committed && j.Phase != RolledBack {
		return ErrPending
	}
	if !s.current(st) || !st.valid() || s.check(live, st.Current.Digest) != nil {
		return ErrRecovery
	}
	old, e := s.inspect(live + ".old")
	if e != nil {
		return e
	}
	if old.Digest != "" {
		if !s.oldMatches(old, &j) {
			return ErrRecovery
		}
		if e = s.remove(live + ".old"); e != nil {
			return e
		}
	}
	if j.Phase == RolledBack {
		bad, e := s.inspect(live + ".failed")
		if e != nil {
			return e
		}
		if bad.Digest != "" {
			if bad.Digest != st.Highest.Digest {
				return ErrRecovery
			}
			return s.remove(live + ".failed")
		}
	}
	return nil
}
