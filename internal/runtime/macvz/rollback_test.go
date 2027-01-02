package macvz

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type inspectRunner struct {
	vms  string
	fail bool
}

func (f *inspectRunner) Run(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, error) {
	if f.fail {
		return nil, errors.New("inspection refused")
	}
	switch strings.Join(args, " ") {
	case "--tty=false list --json":
		return []byte(f.vms), nil
	default:
		panic("unexpected mutation")
	}
}

func localRollbackFixture(t *testing.T) (*Adapter, *inspectRunner, record) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "mac")
	mustDisk(t, runtimeutil.InitRoot(root, "hybridbox/mac-vz/v1"))
	unlock, err := runtimeutil.Lock(root)
	mustDisk(t, err)
	unlock()
	for _, p := range []string{"instances", "lima/_disks"} {
		mustDisk(t, os.MkdirAll(filepath.Join(root, p), 0700))
	}
	f := &inspectRunner{}
	a := New(Config{StateDir: root, Runner: f})
	b := protocol.Sandbox{ID: "sbx-one", NodeID: "node", WorkDiskID: "disk", Owner: "alice", Project: "poc", OrgID: "org", Runtime: "mac-vz", Generation: 1,
		WorkDiskPolicy: protocol.Ephemeral, LeaseID: protocol.NewID("lease"), LeaseEpoch: 1, LeaseExpiresAt: time.Now().UTC(), LeasePhase: protocol.LeaseActive}
	r := record{Sandbox: b, Name: runtimeutil.ShortID("s", b.ID), Disk: runtimeutil.ShortID("w", b.WorkDiskID), Dir: filepath.Dir(a.recPath(b.ID)), EphemeralWorkDisk: true,
		SandboxGeneration: b.Generation, WorkDiskID: b.WorkDiskID, LeaseID: b.LeaseID, WorkDiskState: protocol.DiskDeleted, Deleted: true}
	mustDisk(t, a.write(r))
	return a, f, r
}

func TestRollbackMacLegacyAndCAS(t *testing.T) {
	a, f, r := localRollbackFixture(t)
	for i, id := range []string{"c4d7", "3ef2"} {
		disk := []string{"w7ea08262f6", "wbe2fb00227"}[i]
		legacy := record{Sandbox: protocol.Sandbox{ID: id, WorkDiskID: "ordinary"}, Name: runtimeutil.ShortID("s", id), Disk: disk, Dir: filepath.Dir(a.recPath(id))}
		// Historical display names can start with a digit. The record uses a valid sandbox ID.
		if i == 1 {
			legacy.Sandbox.ID = "sbx-" + id
			legacy.Name = runtimeutil.ShortID("s", legacy.Sandbox.ID)
			legacy.Dir = filepath.Dir(a.recPath(legacy.Sandbox.ID))
		}
		mustDisk(t, a.write(legacy))
		mustDisk(t, os.MkdirAll(a.diskDir(legacy), 0700))
		mustDisk(t, os.WriteFile(filepath.Join(a.diskDir(legacy), "datadisk"), []byte("ordinary"), 0600))
		f.vms += "{\"name\":\"" + legacy.Name + "\",\"status\":\"Stopped\"}\n"
	}
	pre, err := a.Rollback(t.Context(), "", nil, nil)
	mustDisk(t, err)
	t.Logf("local preflight %s", pre.Error())
	moved := 0
	for range 2 {
		checked, err := a.Rollback(t.Context(), pre.Snapshot, nil, func() error {
			lock, e := os.Open(filepath.Join(a.cfg.StateDir, ".lock"))
			mustDisk(t, e)
			defer lock.Close()
			if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				t.Fatal("lock released during move")
			}
			moved++
			return nil
		})
		mustDisk(t, err)
		if !checked.Verified || moved < 1 {
			t.Fatal(checked)
		}
	}
	changed, err := a.Rollback(t.Context(), pre.Snapshot, func() error {
		done := make(chan error, 1)
		go func() { r.Port++; done <- a.write(r) }()
		return <-done
	}, func() error { moved++; return nil })
	if err == nil || moved != 2 || !strings.Contains(changed.Error(), "snapshot_changed") {
		t.Fatal(changed, moved, err)
	}
	for _, id := range []string{"w7ea08262f6", "wbe2fb00227"} {
		raw, err := os.ReadFile(filepath.Join(a.home(), "_disks", id, "datadisk"))
		if err != nil || string(raw) != "ordinary" {
			t.Fatal(id)
		}
	}
}

func TestRollbackMacBlockers(t *testing.T) {
	for _, name := range []string{"active", "retained", "reservation", "owner", "partial", "missing", "corrupt", "unlocked", "symlink", "busy", "mismatch", "process", "lock", "inventory", "error", "duplicate", "ownerless", "missing_root"} {
		t.Run(name, func(t *testing.T) {
			a, f, r := localRollbackFixture(t)
			clean, err := a.Rollback(t.Context(), "", nil, nil)
			mustDisk(t, err)
			root := a.cfg.StateDir
			switch name {
			case "active":
				r.Deleted = false
				mustDisk(t, a.write(r))
			case "retained":
				r.WorkDiskState = protocol.DiskRetained
				mustDisk(t, a.write(r))
			case "reservation":
				r.Allocation = &allocationReservation{DiskBytes: gib}
				mustDisk(t, a.write(r))
			case "owner", "partial", "ownerless":
				dir := a.diskDir(r)
				mustDisk(t, os.MkdirAll(dir, 0700))
				if name != "partial" {
					mustDisk(t, os.WriteFile(filepath.Join(dir, "datadisk"), []byte("raw"), 0600))
				}
				if name == "owner" {
					mustDisk(t, os.WriteFile(filepath.Join(dir, provenanceFile), []byte("{}"), 0600))
				}
			case "missing":
				mustDisk(t, os.RemoveAll(filepath.Join(root, "instances")))
			case "corrupt":
				mustDisk(t, os.WriteFile(a.recPath(r.Sandbox.ID), []byte("{"), 0600))
			case "unlocked":
				mustDisk(t, os.Remove(filepath.Join(root, ".lock")))
			case "symlink":
				p := filepath.Join(a.home(), "_disks")
				mustDisk(t, os.Remove(p))
				mustDisk(t, os.Symlink(t.TempDir(), p))
			case "busy":
				unlock, e := runtimeutil.Lock(root)
				mustDisk(t, e)
				defer unlock()
			case "mismatch":
				mustDisk(t, os.MkdirAll(filepath.Join(root, ephemeralDir, "orphan"), 0700))
			case "process":
				f.vms = `{"name":"` + r.Name + `","status":"Running"}`
			case "lock":
				p := filepath.Join(a.home(), r.Name)
				mustDisk(t, os.Mkdir(p, 0700))
				mustDisk(t, os.WriteFile(filepath.Join(p, "ha.pid"), []byte("123"), 0600))
			case "inventory":
				f.vms = "truncated"
			case "error":
				f.fail = true
			case "duplicate":
				f.vms = `[{"name":"d"},{"name":"d"}]`
			case "missing_root":
				mustDisk(t, os.RemoveAll(root))
			}
			for _, token := range []string{"", clean.Snapshot} {
				var execute func() error
				if token != "" {
					execute = func() error { t.Fatal("unguarded move"); return nil }
				}
				out, err := a.Rollback(t.Context(), token, nil, execute)
				if err == nil || out.Verified || len(out.Blockers) == 0 {
					t.Fatal(out, err)
				}
				t.Log(out.Error())
			}
			if name == "missing_root" && !missing(root) {
				t.Fatal("adopted missing root")
			}
		})
	}
}
