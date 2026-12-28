package upgrader

import (
	"errors"
	"time"
)

const (
	Window        = 60 * time.Second
	requiredBeats = 5
)

type Stamp struct {
	Boot   string        `json:"boot_id"`
	Uptime time.Duration `json:"uptime_ns"`
}

func (t Stamp) valid() bool { return t.Boot != "" && t.Uptime > 0 && t.Uptime+Window > t.Uptime }

type Identity struct {
	PID      int    `json:"pid"`
	Start    string `json:"start_id"`
	Instance string `json:"instance"`
	Digest   string `json:"digest"`
}

func (id Identity) valid() bool {
	return id.PID > 0 && id.Start != "" && id.Instance != "" && isDigest(id.Digest)
}

func (j Journal) WindowBounds() (Stamp, time.Duration) {
	if j.RollbackUsed {
		return j.RollbackStart, j.RollbackStart.Uptime + Window
	}
	return j.Start, j.Deadline
}

var ErrUnhealthy = errors.New("upgrade health check failed")

// A trial belongs to exactly one watched child. Never recover a beat count
// from disk or rebind on restart. Loss of the pipe or child fails the trial.
type Trial struct {
	child    Identity
	start    Stamp
	deadline time.Duration
	last     time.Duration
	count    uint64
	timeout  time.Duration
}

func (s *StateStore) Bind(st *State, id Identity, timeout time.Duration) (*Trial, error) {
	if !s.current(st) {
		return nil, ErrRecovery
	}
	j := &st.Journal
	expected := st.Highest.Digest
	if j.Phase == AutoRollback {
		expected = st.Current.Digest
	} else if j.Phase != Restarting {
		return nil, ErrRecovery
	}
	if !id.valid() || id.Digest != expected || st.blocked(expected) || j.Child != (Identity{}) || timeout <= 0 || s.check(live, expected) != nil {
		return nil, ErrUnhealthy
	}
	j.Child = id
	if j.Phase == Restarting {
		j.Phase = HealthCommit
	}
	if e := s.save(st); e != nil {
		return nil, e
	}
	start, deadline := j.WindowBounds()
	return &Trial{child: id, start: start, deadline: deadline, timeout: timeout}, nil
}

func (t *Trial) Heartbeat(id Identity, seq uint64, at Stamp) error {
	if t.child != id || seq != t.count+1 || at.Boot != t.start.Boot || at.Uptime < t.start.Uptime || at.Uptime >= t.deadline || at.Uptime <= t.last ||
		(t.count > 0 && at.Uptime-t.last >= t.timeout) {
		return ErrUnhealthy
	}
	t.last, t.count = at.Uptime, seq
	return nil
}

// Require a continuous, still-live run through the end of the trial. The
// rollback check is separately bounded; it cannot extend the candidate trial.
func (t *Trial) Check(now Stamp, alive, rollback bool) (bool, error) {
	if !alive || now.Boot != t.start.Boot || now.Uptime < t.start.Uptime || now.Uptime < t.last ||
		(t.count > 0 && now.Uptime-t.last >= t.timeout) {
		return false, ErrUnhealthy
	}
	if now.Uptime < t.deadline && !rollback {
		return false, nil
	}
	if t.count < requiredBeats {
		if now.Uptime < t.deadline {
			return false, nil
		}
		return false, ErrUnhealthy
	}
	if now.Uptime >= t.deadline+t.timeout {
		return false, ErrUnhealthy
	}
	return true, nil
}
func (s *StateStore) Commit(st *State, t *Trial, now Stamp, alive bool) error {
	j := st.Journal
	start, deadline := j.WindowBounds()
	if (j.Phase != HealthCommit && j.Phase != AutoRollback) || t == nil || j.Child != t.child || t.start != start || deadline != t.deadline {
		return ErrRecovery
	}
	ok, e := t.Check(now, alive, j.RollbackUsed)
	if !ok || e != nil {
		return ErrUnhealthy
	}
	return s.finish(st)
}
func (s *StateStore) CommitCLI(st *State) error {
	if st.Target.Role != "cli" || (st.Journal.Phase != Restarting && st.Journal.Phase != AutoRollback) {
		return ErrRecovery
	}
	return s.finish(st)
}
func (s *StateStore) finish(st *State) error {
	if !s.current(st) {
		return ErrRecovery
	}
	next := *st
	if st.Journal.RollbackUsed {
		next.Journal.Phase = RolledBack
	} else {
		next.Journal.Phase = Committed
		next.Current = st.Highest
		next.RollbackFloor = st.MaxSeenSeq
	}
	if next.blocked(next.Current.Digest) || s.check(live, next.Current.Digest) != nil {
		return ErrUnhealthy
	}
	if e := s.save(&next); e != nil {
		return e
	}
	*st = next
	return nil
}
func (s *StateStore) Manual(st *State) error {
	return errors.Join(ErrRecovery, s.phase(st, ManualRecovery))
}

// A rollback is a request against just this live transaction. It grants no
// write authority over the ledger or choice of rollback image.
func (s *StateStore) RequestRollback() error {
	st, e := s.Load()
	if e != nil {
		return e
	}
	switch st.Journal.Phase {
	case Swapping, Restarting, HealthCommit:
		return s.atomic("rollback.request", []byte(st.Journal.Attempt))
	default:
		return errReplay
	}
}
func (s *StateStore) RollbackRequested(st *State) bool {
	b, e := s.read("rollback.request")
	return e == nil && string(b) == st.Journal.Attempt
}
