package macvz

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func mustDisk(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestEphemeralCapacityOutsideAccountingRoot(t *testing.T) {
	a, _, _, r := localFixture(t, "release")
	a.cfg.AccountingRoot = t.TempDir()
	ctx := t.Context()
	before, err := a.Capacity(ctx)
	mustDisk(t, err)
	path := filepath.Join(a.diskDir(r), "objects", "test-payload")
	mustDisk(t, os.WriteFile(path, []byte(strings.Repeat("payload", 1<<17)), 0600))
	after, err := a.Capacity(ctx)
	mustDisk(t, err)
	if before.CommittedDiskBytes != 2*gib || after.CommittedDiskBytes != before.CommittedDiskBytes || after.ManagedDiskBytes <= before.ManagedDiskBytes {
		t.Fatal("wrong local workspace accounting", before, after)
	}
	a.cfg.AccountingRoot = a.cfg.StateDir
	inside, err := a.Capacity(ctx)
	mustDisk(t, err)
	if inside.CommittedDiskBytes-inside.ManagedDiskBytes != after.CommittedDiskBytes-after.ManagedDiskBytes {
		t.Fatal("double counted local workspace", after, inside)
	}
}

type stalledDrive struct {
	driveSession
	close func() error
}

func (d stalledDrive) Close() error { return d.close() }

func TestEphemeralDrainTimeout(t *testing.T) {
	a, _, b, r := localFixture(t, "release")
	key, _ := a.drives.Load(b.ID)
	d := key.(*managedDrive)
	original := d.session
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resume := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	d.session = stalledDrive{original, sync.OnceValue(func() error {
		cancel()
		<-resume
		return original.Close()
	})}
	proof, err := a.ReclaimEphemeral(ctx, b)
	mustDisk(t, err)
	if proof.AlertCode != "bds_drain_timeout" || proof.WorkDiskAbsent || !a.localDrivePresent(r) {
		t.Fatal("stalled writer treated as released", proof)
	}
	unblock()
	deadline := time.Now().Add(5 * time.Second)
	for a.localDrivePresent(r) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	after, err := a.read(b.ID)
	mustDisk(t, err)
	if a.localDrivePresent(r) || missing(a.diskDir(r)) || after.WorkDiskState != protocol.DiskRetained || after.AlertCode != proof.AlertCode {
		t.Fatal("late drain changed quarantine")
	}
	replay, err := a.ReclaimEphemeral(t.Context(), b)
	mustDisk(t, err)
	if replay.AlertCode != proof.AlertCode || missing(a.diskDir(r)) {
		t.Fatal("replay removed quarantined disk")
	}
}

type failedDrain struct{ driveSession }

func (failedDrain) Close() error { return errors.New("failed local close") }

type localRunner struct {
	*nativeRunner
	mode    string
	stops   int
	deletes int
}

func (f *localRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	if f.mode == "separate-lima" {
		if name == "/usr/bin/false" && args[len(args)-1] != "--version" && args[len(args)-1] != "--hbx-vz-nbd" {
			panic("alternate launcher used for management")
		}
		if name == "/usr/bin/sandbox-exec" && slices.Contains(args, "start") && !slices.Contains(args, "/usr/bin/false") {
			panic("managed start missed alternate launcher")
		}
	}
	if strings.HasSuffix(name, "lsof") || len(args) > 1 && args[1] == "disk" {
		panic("external disk command in ephemeral lifecycle")
	}
	if len(args) > 1 && args[0] == "--tty=false" {
		switch args[1] {
		case "stop":
			f.stops++
			if f.mode == "stop" || f.mode == "force" && !slices.Contains(args, "--force") {
				return nil, errors.New("stop failed")
			}
		case "delete":
			f.deletes++
			if f.state != "Stopped" || f.mode == "delete" {
				return nil, errors.New("delete refused")
			}
			if f.mode == "still-running" {
				f.state = "Running"
				return nil, nil
			}
			if err := os.RemoveAll(filepath.Join(f.home, args[2])); err != nil {
				return nil, err
			}
		}
	}
	return f.nativeRunner.Run(ctx, env, input, name, args...)
}

func localFixture(t *testing.T, mode string) (*Adapter, *localRunner, protocol.Sandbox, record) {
	t.Helper()
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("Apple silicon adapter")
	}
	a, f, s := fixture(t)
	t.Cleanup(func() { _ = a.Close() })
	lima := &localRunner{nativeRunner: &nativeRunner{fakeRunner: f}, mode: mode}
	if a.Probe(t.Context()).EphemeralWorkDiskSupported {
		t.Fatal("unpatched Lima advertised ephemeral BDS")
	}
	a.run = lima
	if mode == "separate-lima" {
		a.cfg.LimaVZNBD = "/usr/bin/false"
	}
	s.OrgID, s.Desired, s.Generation = "org", "running", 1
	s.LeaseID, s.LeaseEpoch, s.LeasePhase = protocol.NewID("lease"), 1, protocol.LeaseActive
	s.LeaseExpiresAt = time.Now().Add(time.Minute)
	s.WorkDiskPolicy, s.WorkDiskState = protocol.Ephemeral, protocol.DiskProvisioning
	s.Resources.DiskGiB = 2
	ctx := t.Context()
	if _, ok, err := a.ClaimWarmVM(ctx, s); ok || err != nil {
		t.Fatal("warm pool accepted ephemeral")
	}
	state, err := a.Create(ctx, s)
	mustDisk(t, err)
	if !state.Ready || !strings.HasPrefix(lima.endpoint, "nbd://127.0.0.1:") || !strings.Contains(lima.mount, "mkfs.ext4") {
		t.Fatal("missing VZ workspace")
	}
	r, err := a.read(s.ID)
	mustDisk(t, err)
	if !a.liveDrive(r) || !r.VolumePending || r.Sandbox.VolumeID != "" || r.Sandbox.VolumeWriterEpoch != 0 {
		t.Fatal("not exclusively local")
	}
	root, code := a.verifyEphemeralDisk(r)
	if code != "" {
		t.Fatal(code)
	}
	root.Close()
	for _, name := range []string{"record.json", "network.sb", "lima.yaml"} {
		data, err := os.ReadFile(filepath.Join(r.Dir, name))
		mustDisk(t, err)
		if strings.Contains(string(data), lima.endpoint) || strings.Contains(string(data), "additionalDisks") {
			t.Fatal("unsafe launch metadata")
		}
	}
	if !missing(filepath.Join(a.home(), "_disks", r.Disk)) {
		t.Fatal("allocated a raw disk")
	}
	s.LeasePhase, s.WorkDiskState, s.LeaseEpoch = protocol.LeaseTearingDown, protocol.DiskDeleting, 3
	s.AccessRevoked, s.Desired = true, "deleted"
	return a, lima, s, r
}

func TestEphemeralReclaim(t *testing.T) {
	for _, mode := range []string{"release", "force", "restart", "owner", "symlink", "alias", "stop", "delete", "still-running", "tombstone", "remove", "writer-busy", "drain", "parent-symlink", "separate-lima"} {
		t.Run(mode, func(t *testing.T) {
			a, f, b, r := localFixture(t, mode)
			ctx := t.Context()
			dir := a.diskDir(r)
			owner := filepath.Join(dir, provenanceFile)
			value, _ := a.drives.Load(b.ID)
			d := value.(*managedDrive)
			c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strings.Split(strings.TrimPrefix(f.endpoint, "nbd://127.0.0.1:"), "/")[0]), time.Second)
			mustDisk(t, err)
			defer c.Close()
			wantAlert := ""
			switch mode {
			case "owner":
				mustDisk(t, os.WriteFile(owner, []byte("{}"), 0600))
				wantAlert = "disk_owner_mismatch"
			case "symlink":
				mustDisk(t, os.Rename(owner, owner+".save"))
				mustDisk(t, os.Symlink(owner+".save", owner))
				wantAlert = "disk_inode_mismatch"
			case "parent-symlink":
				parent := filepath.Dir(dir)
				mustDisk(t, os.Rename(parent, parent+"-save"))
				mustDisk(t, os.Symlink(parent+"-save", parent))
				if _, err := a.Capacity(ctx); err == nil {
					t.Fatal("accounting followed a symlink")
				}
				wantAlert = "disk_identity_unverified"
			case "alias":
				mustDisk(t, os.Rename(dir, dir+"-original"))
				mustDisk(t, os.Symlink(dir+"-original", dir))
				wantAlert = "disk_identity_unverified"
			case "stop":
				wantAlert = "compute_stop_failed"
			case "delete":
				wantAlert = "compute_delete_failed"
			case "still-running":
				wantAlert = "compute_absence_unverified"
			case "tombstone":
				r.Deleted = true
				mustDisk(t, a.write(r))
				wantAlert = "compute_still_present"
			case "drain":
				session := d.session
				d.session = failedDrain{session}
				defer func() { d.session = session }()
				wantAlert = "bds_drain_failed"
			case "remove":
				a.removeLocal = func(*os.Root, string) error {
					if f.state != "" || a.localDrivePresent(r) {
						t.Fatal("removal before retirement")
					}
					return os.ErrPermission
				}
				wantAlert = "disk_delete_failed"
			case "restart", "writer-busy":
				if mode == "restart" {
					mustDisk(t, a.Close())
				} else {
					wantAlert = "bds_writer_busy"
				}
				prev := a
				a = New(a.cfg)
				a.run = f
				a.hostCapacity = prev.hostCapacity
				defer a.Close()
			}
			invalid := b
			invalid.AccessRevoked = false
			if _, err := a.ReclaimEphemeral(ctx, invalid); err == nil || f.stops != 0 {
				t.Fatal("teardown before revocation")
			}
			p, err := a.ReclaimEphemeral(ctx, b)
			mustDisk(t, err)
			if p.AlertCode != wantAlert || p.LeaseEpoch != 3 || p.WorkDiskID != b.WorkDiskID || p.SandboxGeneration != 1 || p.SandboxID != b.ID || p.LeaseID != b.LeaseID {
				t.Fatal(p)
			}
			after, err := a.read(b.ID)
			mustDisk(t, err)
			if wantAlert != "" {
				if after.WorkDiskState != protocol.DiskRetained || after.AlertCode != wantAlert || missing(dir) || p.NodeReleased() {
					t.Fatal("discarded evidence", p)
				}
				if mode == "drain" && !a.localDrivePresent(r) {
					t.Fatal("forgot undrained writer")
				}
				if mode == "stop" && f.deletes != 0 {
					t.Fatal("deleted running VM")
				}
			} else {
				if !p.NodeReleased() || !missing(dir) || a.localDrivePresent(r) || after.VolumePending || !after.Deleted || after.WorkDiskState != protocol.DiskDeleted {
					t.Fatal(p)
				}
				if (mode == "force") != (f.stops == 2) {
					t.Fatal("unexpected force stop", f.stops)
				}
				select {
				case <-d.listener.Done():
				default:
					t.Fatal("listener still active")
				}
				ev := after.Teardown
				if ev.StoppedAt.IsZero() || ev.StoppedAt.After(ev.ComputeAbsentAt) || ev.ComputeAbsentAt.After(ev.DriveClosedAt) || ev.DriveClosedAt.After(ev.RemovedAt) {
					t.Fatal(ev)
				}
			}
			prior := f.deletes
			replay, err := a.ReclaimEphemeral(ctx, b)
			mustDisk(t, err)
			if replay.AlertCode != wantAlert || replay.NodeReleased() != p.NodeReleased() || f.deletes != prior {
				t.Fatal("receipt replay changed state", replay)
			}
		})
	}
}
