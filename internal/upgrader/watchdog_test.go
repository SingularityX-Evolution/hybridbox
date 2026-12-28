package upgrader

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func staged(t *testing.T) (*StateStore, State) {
	s, st, a := enrolled(t)
	m := a.manifest(11, "new")
	_, e := s.plan(&st, encode(t, a.bundle(t, m)), epoch, false)
	must(t, e)
	must(t, s.atomic("download.part", []byte("new")))
	must(t, s.copyImage("download.part", live+".new", st.Highest.Digest))
	must(t, s.phase(&st, Draining))
	return s, st
}
func clock() (Stamp, error) { return Stamp{"boot", time.Hour}, nil }

func started(t *testing.T) (*StateStore, State) {
	s, st := staged(t)
	must(t, s.Switch(&st, clock, epoch))
	if st.Journal.Phase != Restarting || st.RollbackFloor != 10 {
		t.Fatal("premature commit")
	}
	if s.Cleanup(&st) == nil {
		t.Fatal("deleted protected slot")
	}
	return s, st
}
func bind(t *testing.T, s *StateStore, st *State) *Trial {
	id := Identity{42, "fresh", "generation", st.Highest.Digest}
	if st.Journal.RollbackUsed {
		id = Identity{43, "restored", "another", st.Current.Digest}
	}
	trial, e := s.Bind(st, id, 650*time.Millisecond)
	must(t, e)
	return trial
}
func beats(t *testing.T, trial *Trial, n int) {
	for i := 1; i <= n; i++ {
		at := Stamp{trial.start.Boot, trial.deadline - time.Duration(6-i)*200*time.Millisecond}
		must(t, trial.Heartbeat(trial.child, uint64(i), at))
	}
}
func TestFiveBeatsAndCommit(t *testing.T) {
	s, st := started(t)
	trial := bind(t, s, &st)
	beats(t, trial, 5)
	now := Stamp{"boot", time.Hour + Window}
	if s.Commit(&st, trial, Stamp{"boot", now.Uptime - time.Millisecond}, true) == nil {
		t.Fatal("early commit")
	}
	must(t, s.Commit(&st, trial, now, true))
	st, e := s.Load()
	must(t, e)
	if st.RollbackFloor != 11 || st.Current != st.Highest || st.Journal.Phase != Committed {
		t.Fatal("commit")
	}
	if s.Rollback(&st, now) == nil || s.RequestRollback() == nil {
		t.Fatal("committed rollback")
	}
	must(t, s.check(live+".old", sum([]byte("old"))))
	must(t, s.Cleanup(&st))
	if _, e = os.Stat(filepath.Join(s.dir, live+".old")); !os.IsNotExist(e) {
		t.Fatal("orphan left")
	}
}
func TestFailedTrialAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alive bool
		at    Stamp
	}{
		{"crash after four", false, Stamp{"boot", time.Hour + Window - 300*time.Millisecond}},
		{"timeout", true, Stamp{"boot", time.Hour + Window}},
		{"reboot", true, Stamp{"other", time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st := started(t)
			trial := bind(t, s, &st)
			beats(t, trial, 4)
			if s.Commit(&st, trial, tc.at, tc.alive) == nil {
				t.Fatal("committed")
			}
			st, e := s.Load()
			must(t, e)
			if st.Journal.Phase != HealthCommit || st.Journal.Deadline != time.Hour+Window {
				t.Fatal("lost deadline")
			}
			if _, e = s.Bind(&st, trial.child, time.Second); e == nil {
				t.Fatal("trial resumed on crash")
			}
			must(t, s.RequestRollback())
			if !s.RollbackRequested(&st) {
				t.Fatal("rollback request")
			}
			must(t, s.Rollback(&st, tc.at))
			if st.Journal.Deadline != time.Hour+Window {
				t.Fatal("candidate deadline reset during recovery")
			}
			if st.Journal.Phase != AutoRollback || st.RollbackFloor != 10 || st.MaxSeenSeq != 11 || !st.blocked(st.Highest.Digest) {
				t.Fatal("bad rollback watermarks")
			}
			must(t, s.check(live, sum([]byte("old"))))
			previous := bind(t, s, &st)
			beats(t, previous, 5)
			must(t, s.Commit(&st, previous, Stamp{tc.at.Boot, previous.deadline}, true))
			st, e = s.Load()
			must(t, e)
			if st.Journal.Phase != RolledBack || !st.Journal.RollbackUsed || s.Rollback(&st, tc.at) == nil {
				t.Fatal("second rollback allowed")
			}
			if st.accept(st.Highest) == nil {
				t.Fatal("quarantined image accepted")
			}
		})
	}
}
func TestRollbackFailsClosed(t *testing.T) {
	for _, mode := range []string{"revoked", "slot substituted", "crash during rollback"} {
		t.Run(mode, func(t *testing.T) {
			s, st := started(t)
			now, _ := clock()
			switch mode {
			case "revoked":
				st.Revoked = append(st.Revoked, st.Current.Digest)
				must(t, s.save(&st))
			case "slot substituted":
				must(t, s.atomic(live+".old", []byte("foreign")))
			case "crash during rollback":
				must(t, s.Rollback(&st, now))
				bind(t, s, &st)
			}
			if !errors.Is(s.Rollback(&st, now), ErrRecovery) {
				t.Fatal("unsafe rollback")
			}
			disk, e := s.Load()
			must(t, e)
			if disk.Journal.Phase != ManualRecovery || s.Rollback(&disk, now) == nil {
				t.Fatal("did not freeze")
			}
		})
	}
}
func TestInterruptedSwap(t *testing.T) {
	for _, step := range []string{"intent", "gap", "published"} {
		t.Run(step, func(t *testing.T) {
			s, st := staged(t)
			now, _ := clock()
			st.Journal.Start, st.Journal.Deadline = now, now.Uptime+Window
			must(t, s.phase(&st, Swapping))
			switch step {
			case "gap":
				must(t, s.move(live, live+".old", false))
			case "published":
				must(t, s.publish(&st.Journal))
			}
			disk, e := s.Load()
			must(t, e)
			must(t, s.Rollback(&disk, now))
			must(t, s.check(live, disk.Current.Digest))
		})
	}
}
func TestNTFSRenameRecovery(t *testing.T) {
	original := image{"old", "file-1"}
	next := image{"new", "file-2"}
	j := Journal{Previous: Slot{Release: Release{Digest: "old"}}, OriginalID: "file-1"}
	files := map[string]image{"live": original, "new": next}
	failure := errors.New("occupied")
	move := func(from, to string, replace bool) error {
		if replace || files[to] != (image{}) || files[from] == (image{}) {
			t.Fatal("unsafe move")
		}
		if from == "new" {
			if reconcile(j, "new", files["live"], files["backup"], files["new"], true) != gap {
				t.Fatal("gap not recoverable")
			}
			return failure
		}
		files[to] = files[from]
		delete(files, from)
		return nil
	}
	if !errors.Is(doubleRename(move, "live", "backup", "new"), failure) || files["live"] != original {
		t.Fatal("old not restored immediately")
	}
	if reconcile(j, "new", next, original, image{}, false) != ambiguous {
		t.Fatal("ignored wrong file ID")
	}
	if reconcile(j, "new", next, original, next, true) != ambiguous {
		t.Fatal("ambiguous candidates")
	}
}

func TestIdentitySequenceAndLiveness(t *testing.T) {
	s, st := started(t)
	id := Identity{1, "start", "instance", st.Current.Digest}
	if _, e := s.Bind(&st, id, 650*time.Millisecond); e == nil {
		t.Fatal("wrong image")
	}
	trial := bind(t, s, &st)
	first := Stamp{"boot", time.Hour + time.Second}
	must(t, trial.Heartbeat(trial.child, 1, first))
	if trial.Heartbeat(id, 2, first) == nil || trial.Heartbeat(trial.child, 1, first) == nil {
		t.Fatal("replayed receipt")
	}
	if _, e := trial.Check(Stamp{"boot", first.Uptime + 650*time.Millisecond}, true, false); e == nil {
		t.Fatal("expired heartbeat")
	}
	stamp, e := SystemClock()
	must(t, e)
	if !stamp.valid() {
		t.Fatal(stamp)
	}
}

func TestSwitchReservesBothRollbackPaths(t *testing.T) {
	s, st := staged(t)
	must(t, s.atomic(live+".failed", []byte("unrelated")))
	if !errors.Is(s.Switch(&st, clock, epoch), ErrRecovery) || st.Journal.Phase != Draining {
		t.Fatal("swapped with occupied rollback path")
	}
	must(t, s.check(live, st.Current.Digest))
	must(t, s.check(live+".failed", sum([]byte("unrelated"))))
}
