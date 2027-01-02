package macvz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

const provenanceFile = ".hbx-ephemeral-owner.json"

type diskOwner struct {
	SandboxID  string `json:"sandbox_id"`
	Generation int64  `json:"generation"`
	WorkDiskID string `json:"work_disk_id"`
	LeaseID    string `json:"lease_id"`
	Policy     string `json:"work_disk_policy"`
}

func (r record) owner() diskOwner {
	return diskOwner{r.Sandbox.ID, r.SandboxGeneration, r.WorkDiskID, r.LeaseID, protocol.Ephemeral}
}

func (r record) localEvidence() bool {
	return r.EphemeralWorkDisk || r.WorkDiskID != "" || r.SandboxGeneration != 0 || r.LeaseID != "" ||
		r.Sandbox.LeaseEvidence() || r.WorkDiskState != "" || r.DiskInode != 0 || r.WALInode != 0 ||
		r.ObjectsInode != 0 || r.OwnerInode != 0 || r.Teardown != nil || r.AlertCode != ""
}

func (r record) matchesPolicy(b protocol.Sandbox) bool {
	if !r.EphemeralWorkDisk {
		return !b.LeaseEvidence() && !r.Sandbox.LeaseEvidence()
	}
	s := r.Sandbox
	return s.HasWorkDiskLease() && b.HasWorkDiskLease() &&
		!r.Blank && !r.Builder && !r.ClonePending && r.Origin == "" && r.SourceLabel == "" && r.DiskOrigin == "" && len(r.HostMounts) == 0 &&
		s.ID == b.ID && s.NodeID == b.NodeID && s.Project == b.Project && s.OrgID == b.OrgID && s.Owner == b.Owner &&
		s.WorkDiskID == b.WorkDiskID && r.WorkDiskID == b.WorkDiskID &&
		s.Generation == b.Generation && r.SandboxGeneration == b.Generation &&
		s.LeaseID == b.LeaseID && r.LeaseID == b.LeaseID && r.Name == runtimeutil.ShortID("s", b.ID) && r.Disk == runtimeutil.ShortID("w", b.WorkDiskID)
}

const ephemeralDir = "ephemeral-bds"

func (a *Adapter) diskDir(r record) string {
	if r.EphemeralWorkDisk {
		return filepath.Join(a.cfg.StateDir, ephemeralDir, r.WorkDiskID)
	}
	return filepath.Join(a.home(), "_disks", r.Disk)
}
func missing(path string) bool { _, err := os.Lstat(path); return errors.Is(err, os.ErrNotExist) }

// Check each directory component beneath the owned root before opening any leaf.
func safeDirs(paths ...string) bool {
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

func (a *Adapter) freshDisk(r record) bool {
	return safeDirs(a.cfg.StateDir, a.home(), filepath.Join(a.home(), "_disks"), filepath.Join(a.cfg.StateDir, ephemeralDir)) &&
		missing(filepath.Join(a.cfg.StateDir, ephemeralDir, r.Sandbox.WorkDiskID)) &&
		missing(filepath.Join(a.home(), r.Name)) && missing(filepath.Join(a.home(), "_disks", r.Disk))
}

func openRegular(path string) (*os.File, uint64, string) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, "disk_identity_unverified"
	}
	if !info.Mode().IsRegular() {
		return nil, 0, "disk_symlink_rejected"
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, "disk_identity_unverified"
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, 0, "disk_inode_mismatch"
	}
	st, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 || st.Nlink != 1 {
		f.Close()
		return nil, 0, "disk_shared_reference"
	}
	return f, st.Ino, ""
}

func (a *Adapter) exclusiveRecord(r record) string {
	if !safeDirs(filepath.Join(a.cfg.StateDir, "instances")) {
		return "evidence_incomplete"
	}
	entries, err := os.ReadDir(filepath.Join(a.cfg.StateDir, "instances"))
	if err != nil {
		return "evidence_incomplete"
	}
	for _, entry := range entries {
		if entry.Name() == r.Sandbox.ID {
			continue
		}
		if !entry.IsDir() {
			return "evidence_incomplete"
		}
		other, err := a.read(entry.Name())
		if err != nil {
			return "evidence_incomplete"
		}
		if other.Disk == r.Disk || other.Sandbox.WorkDiskID == r.WorkDiskID || other.WorkDiskID == r.WorkDiskID || other.Name == r.Name {
			return "disk_shared_reference"
		}
	}
	return ""
}

// Check each child before and after opening. Root methods cannot escape into
// another installation if a directory is renamed while the VM is running.
func privateRoot(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("unsafe ephemeral directory")
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, errors.New("ephemeral directory changed")
	}
	return root, nil
}

func (a *Adapter) diskParent(create bool) (*os.Root, error) {
	info, err := os.Lstat(a.cfg.StateDir)
	if err != nil || !info.IsDir() || !safeDirs(filepath.Dir(a.cfg.StateDir)) {
		return nil, errors.New("unsafe runtime directory")
	}
	root, err := os.OpenRoot(a.cfg.StateDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("runtime directory changed")
	}
	if create {
		if err = root.Mkdir(ephemeralDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return privateRoot(root, ephemeralDir)
}

func inode(dir *os.Root, name string, regular bool) uint64 {
	info, err := dir.Lstat(name)
	if err != nil {
		return 0
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	if regular {
		if !info.Mode().IsRegular() || st.Nlink != 1 || info.Mode().Perm() != 0600 {
			return 0
		}
	} else if !info.IsDir() || info.Mode().Perm() != 0700 {
		return 0
	}
	return st.Ino
}

func (a *Adapter) attachEphemeral(ctx context.Context, r *record) (*managedDrive, error) {
	if !r.matchesPolicy(r.Sandbox) || r.WorkDiskState != protocol.DiskProvisioning || r.VolumePending || r.DiskInode != 0 ||
		r.Sandbox.AccessRevoked || r.Sandbox.LeasePhase != protocol.LeaseActive || !time.Now().Before(r.Sandbox.LeaseExpiresAt) ||
		a.localDrivePresent(*r) || a.exclusiveRecord(*r) != "" {
		return nil, bds.ErrFenced
	}
	parent, err := a.diskParent(true)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err = parent.Mkdir(r.WorkDiskID, 0700); err != nil {
		return nil, err
	}
	disk, err := privateRoot(parent, r.WorkDiskID)
	if err != nil {
		return nil, err
	}
	defer disk.Close()
	owner := r.owner()
	f, err := disk.OpenFile(provenanceFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err = json.NewEncoder(f).Encode(owner); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	session, err := bds.OpenEphemeral(ctx, disk, r.WorkDiskID, uint64(r.Sandbox.Resources.DiskGiB)<<30)
	if err != nil {
		return nil, err
	}
	attached := false
	defer func() {
		if !attached {
			_ = session.Close()
		}
	}()
	r.DiskInode, r.OwnerInode = inode(disk, ".", false), inode(disk, provenanceFile, true)
	r.WALInode, r.ObjectsInode = inode(disk, "wal", false), inode(disk, "objects", false)
	if code := verifyOwner(disk, *r); code != "" {
		return nil, errors.New(code)
	}
	if inode(parent, r.WorkDiskID, false) != r.DiskInode {
		return nil, bds.ErrFenced
	}
	// Record ownership and the pending writer before publishing the endpoint.
	r.WorkDiskState, r.VolumePending = protocol.DiskAllocated, true
	if err = syncRoot(disk); err != nil {
		return nil, err
	}
	if err = syncRoot(parent); err != nil {
		return nil, err
	}
	if err = a.write(*r); err != nil {
		return nil, err
	}
	if err = runtimeutil.SyncDir(r.Dir); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	listener, err := session.ListenNBD(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	d := &managedDrive{session: session, listener: listener, epoch: 1, local: &owner}
	if _, exists := a.drives.LoadOrStore(r.Sandbox.ID, d); exists {
		return nil, bds.ErrFenced
	}
	attached = true
	return d, nil
}

func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func verifyOwner(disk *os.Root, r record) string {
	if r.DiskInode == 0 || r.OwnerInode == 0 || r.WALInode == 0 || r.ObjectsInode == 0 ||
		inode(disk, ".", false) != r.DiskInode || inode(disk, provenanceFile, true) != r.OwnerInode ||
		inode(disk, "wal", false) != r.WALInode || inode(disk, "objects", false) != r.ObjectsInode {
		return "disk_inode_mismatch"
	}
	f, err := disk.OpenFile(provenanceFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "disk_identity_unverified"
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || st.Sys().(*syscall.Stat_t).Ino != r.OwnerInode {
		return "disk_identity_unverified"
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	var owner diskOwner
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&owner) != nil || dec.Decode(new(any)) != io.EOF || owner != r.owner() {
		return "disk_owner_mismatch"
	}
	return ""
}

func (a *Adapter) verifyEphemeralDisk(r record) (*os.Root, string) {
	parent, err := a.diskParent(false)
	if err != nil {
		return nil, "disk_identity_unverified"
	}
	defer parent.Close()
	disk, err := privateRoot(parent, r.WorkDiskID)
	if err != nil {
		return nil, "disk_identity_unverified"
	}
	if code := verifyOwner(disk, r); code != "" {
		disk.Close()
		return nil, code
	}
	return disk, ""
}

func (a *Adapter) localDrivePresent(r record) bool {
	found := false
	a.drives.Range(func(key, value any) bool {
		d := value.(*managedDrive)
		found = key == r.Sandbox.ID || d.local != nil && d.local.WorkDiskID == r.WorkDiskID
		return !found
	})
	return found
}

// Never remove a local entry before Close has fenced its writer, joined all
// connections and read-ahead and released the WAL directory lock.
func (a *Adapter) closeLocalDrive(key any, d *managedDrive) error {
	if err := d.session.Close(); err != nil {
		return err
	}
	select {
	case <-d.listener.Done():
	default:
		return bds.ErrFenced
	}
	a.drives.CompareAndDelete(key, d)
	return nil
}

func (a *Adapter) closeEphemeral(r record) error {
	if v, ok := a.drives.Load(r.Sandbox.ID); ok {
		d := v.(*managedDrive)
		if d.local == nil || *d.local != r.owner() {
			return bds.ErrFenced
		}
		if err := a.closeLocalDrive(r.Sandbox.ID, d); err != nil {
			return err
		}
	}
	if a.localDrivePresent(r) {
		return bds.ErrFenced
	}
	return nil
}

// The filesystem may stall after the VM stops. Let Close finish fencing
// and draining, but never start removal in the background after a timeout.
func (a *Adapter) drainEphemeral(ctx context.Context, r record) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.closeEphemeral(r) }()
	select {
	case <-ctx.Done():
		return "bds_drain_timeout"
	case err := <-done:
		if err != nil {
			return "bds_drain_failed"
		}
		if ctx.Err() != nil {
			return "bds_drain_timeout"
		}
		return ""
	}
}

type localTeardown struct {
	StoppedAt       time.Time
	ComputeAbsentAt time.Time
	DriveClosedAt   time.Time
	RemovedAt       time.Time
	Forced          bool
}

// A tombstone cannot substitute for a live Lima lookup. Only an observed
// stop with a disconnected host agent permits non-forced compute deletion.
func (a *Adapter) retireCompute(ctx context.Context, r *record) string {
	live := *r
	live.Deleted = false
	state, err := a.limaState(ctx, live)
	if err != nil {
		return "compute_state_unverified"
	}
	if r.Deleted && state.State != "absent" {
		return "compute_still_present"
	}
	if r.Teardown == nil {
		r.Teardown = &localTeardown{}
	}
	if state.State != "stopped" && state.State != "absent" {
		grace, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err = a.lima(grace, "stop", r.Name)
		if err == nil {
			state, err = a.waitStopped(grace, live)
		}
		cancel()
		if err != nil {
			state, err = a.limaState(ctx, live)
			if err != nil {
				return "compute_stop_unverified"
			}
			if state.State != "stopped" && state.State != "absent" {
				r.Teardown.Forced = true
				if _, err = a.lima(ctx, "stop", "--force", r.Name); err != nil {
					return "compute_stop_failed"
				}
			}
		}
	}
	state, err = a.waitStopped(ctx, live)
	if err != nil {
		return "compute_stop_unverified"
	}
	if state.State == "stopped" {
		r.Teardown.StoppedAt = time.Now().UTC()
		if _, err = a.lima(ctx, "delete", r.Name); err != nil {
			return "compute_delete_failed"
		}
	}
	state, err = a.limaState(ctx, live)
	if err != nil || state.State != "absent" || !missing(filepath.Join(a.home(), r.Name)) {
		return "compute_absence_unverified"
	}
	if r.Teardown.ComputeAbsentAt.IsZero() {
		r.Teardown.ComputeAbsentAt = time.Now().UTC()
	}
	r.Deleted, r.Allocation, r.Unclean = true, nil, false
	return ""
}

// Reopen the WAL through the verified directory and take the same lock BDS
// holds for its lifetime. This also handles an agent crash with no live map.
func (a *Adapter) removeEphemeralDisk(ctx context.Context, r *record) string {
	if !safeDirs(a.cfg.StateDir, filepath.Join(a.cfg.StateDir, ephemeralDir)) {
		return "disk_identity_unverified"
	}
	if missing(a.diskDir(*r)) {
		if a.localDrivePresent(*r) || r.VolumePending {
			return "writer_still_present"
		}
		switch r.WorkDiskState {
		case protocol.DiskProvisioning:
			if r.DiskInode != 0 {
				return "evidence_incomplete"
			}
		case protocol.DiskDeleting, protocol.DiskDeleted:
			if r.DiskInode != 0 && r.Teardown.DriveClosedAt.IsZero() {
				return "evidence_incomplete"
			}
		default:
			return "disk_identity_unverified"
		}
	} else {
		if r.WorkDiskState != protocol.DiskAllocated && r.WorkDiskState != protocol.DiskDeleting {
			return "disk_identity_unverified"
		}
		parent, err := a.diskParent(false)
		if err != nil {
			return "disk_identity_unverified"
		}
		defer parent.Close()
		disk, err := privateRoot(parent, r.WorkDiskID)
		if err != nil {
			return "disk_identity_unverified"
		}
		defer disk.Close()
		if code := verifyOwner(disk, *r); code != "" {
			return code
		}
		if code := a.drainEphemeral(ctx, *r); code != "" {
			return code
		}
		wal, err := disk.Open("wal")
		if err != nil {
			return "bds_lock_unverified"
		}
		defer wal.Close()
		st, err := wal.Stat()
		if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Ino != r.WALInode ||
			syscall.Flock(int(wal.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return "bds_writer_busy"
		}
		r.VolumePending = false
		r.Teardown.DriveClosedAt = time.Now().UTC()
		r.WorkDiskState = protocol.DiskDeleting
		if err = a.write(*r); err != nil || runtimeutil.SyncDir(r.Dir) != nil {
			return "disk_intent_failed"
		}
		if code := verifyOwner(disk, *r); code != "" {
			return code
		}
		if inode(parent, r.WorkDiskID, false) != r.DiskInode || a.localDrivePresent(*r) {
			return "disk_identity_unverified"
		}
		if ctx.Err() != nil || a.removeLocal(parent, r.WorkDiskID) != nil {
			return "disk_delete_failed"
		}
		if _, err = parent.Lstat(r.WorkDiskID); !errors.Is(err, os.ErrNotExist) || syncRoot(parent) != nil {
			return "disk_absence_unverified"
		}
	}
	if !missing(a.diskDir(*r)) || a.localDrivePresent(*r) {
		return "disk_absence_unverified"
	}
	if r.Teardown.RemovedAt.IsZero() {
		r.Teardown.RemovedAt = time.Now().UTC()
	}
	r.WorkDiskState = protocol.DiskDeleted
	return ""
}

// ReclaimEphemeral is the only automatic removal path. A failure is sticky:
// reconciling the same intent may resend a receipt, never retry a bad deletion.
func (a *Adapter) ReclaimEphemeral(ctx context.Context, b protocol.Sandbox) (*protocol.TeardownReceipt, error) {
	if !b.HasWorkDiskLease() || b.LeaseEpoch < 2 || b.LeasePhase != protocol.LeaseTearingDown ||
		!b.AccessRevoked || b.Desired != "deleted" || b.WorkDiskState != protocol.DiskDeleting {
		return nil, errors.New("invalid teardown intent")
	}
	unlock, err := a.begin()
	if err != nil {
		return nil, err
	}
	defer unlock()
	proof := &protocol.TeardownReceipt{SandboxID: b.ID, SandboxGeneration: b.Generation, Project: b.Project, NodeID: b.NodeID, WorkDiskID: b.WorkDiskID,
		LimaInstanceName: runtimeutil.ShortID("s", b.ID), LimaDiskName: runtimeutil.ShortID("w", b.WorkDiskID), LeaseID: b.LeaseID, LeaseEpoch: b.LeaseEpoch}
	var r record
	owned := false
	finish := func(code string) (*protocol.TeardownReceipt, error) {
		if owned {
			if code != "" {
				r.WorkDiskState, r.AlertCode = protocol.DiskRetained, code
			}
			if err := a.write(r); err != nil {
				return nil, err
			}
			if proof.ComputeAbsent {
				if _, err := a.measureWithReceipt(ctx, "", false, make(map[string]int64), proof); err != nil {
					if code == "" {
						return nil, err
					}
					proof.NodeSlotContribution, proof.NodeDiskContributionBytes = nil, nil
				}
			}
		}
		proof.AlertCode, proof.VerifiedAt = code, time.Now().UTC()
		return proof, nil
	}
	path := a.recPath(b.ID)
	if !safeDirs(filepath.Dir(filepath.Dir(path)), filepath.Dir(path), a.home()) {
		return finish("evidence_incomplete")
	}
	data, err := rollbackRead(path)
	if err != nil || json.Unmarshal(data, &r) != nil {
		return finish("evidence_incomplete")
	}
	r, err = a.validateRecord(b.ID, r)
	if err != nil || !r.EphemeralWorkDisk || !r.matchesPolicy(b) || r.Sandbox.LeaseEpoch >= b.LeaseEpoch {
		return finish("evidence_incomplete")
	}
	owned = true
	if r.WorkDiskState == protocol.DiskRetained {
		live := r
		live.Deleted = false
		state, check := a.limaState(ctx, live)
		proof.ComputeAbsent = check == nil && r.Deleted && r.Allocation == nil && state.State == "absent" && missing(filepath.Join(a.home(), r.Name))
		if r.AlertCode == "" {
			return finish("evidence_incomplete")
		}
		return finish(r.AlertCode)
	}
	if !safeDirs(filepath.Join(a.home(), r.Name)) {
		return finish("compute_identity_unverified")
	}
	if code := a.exclusiveRecord(r); code != "" {
		return finish(code)
	}
	if code := a.retireCompute(ctx, &r); code != "" {
		return finish(code)
	}
	proof.ComputeAbsent = true
	if code := a.removeEphemeralDisk(ctx, &r); code != "" {
		return finish(code)
	}
	proof.WorkDiskAbsent = true
	return finish("")
}
