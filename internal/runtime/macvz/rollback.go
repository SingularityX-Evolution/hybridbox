package macvz

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type inventoryEntry struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

func inventory(raw []byte) (map[string]string, error) {
	var items []inventoryEntry
	raw = bytes.TrimSpace(raw)
	if bytes.HasPrefix(raw, []byte("[")) {
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(raw))
		for {
			var item inventoryEntry
			if err := dec.Decode(&item); err == io.EOF {
				break
			} else if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
	}
	out := map[string]string{}
	for _, item := range items {
		if _, dup := out[item.Name]; dup || !protocol.ValidID(item.Name) {
			return nil, errors.New("invalid Lima inventory")
		}
		out[item.Name] = item.Status
	}
	return out, nil
}

func rollbackRead(path string) ([]byte, error) {
	f, _, code := openRegular(path)
	if code != "" {
		return nil, errors.New(code)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil, errors.New("runtime state unreadable")
	}
	return raw, nil
}

// Gather metadata without opening disk contents. Only a validated, ordinary
// record can explain an unmarked disk. Never infer ownership from a short ID.
func (a *Adapter) rollbackScan(ctx context.Context, lock *os.File) *protocol.RollbackReport {
	report := &protocol.RollbackReport{Nodes: 1, Blockers: []protocol.RollbackBlock{}}
	root := a.cfg.StateDir
	instances := filepath.Join(root, "instances")
	disks := filepath.Join(a.home(), "_disks")
	h := sha256.New()
	enc := json.NewEncoder(h)
	stamp := func(path string, dir bool) bool {
		info, err := os.Lstat(path)
		if err != nil || dir != info.IsDir() || !dir && !info.Mode().IsRegular() {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !dir && st.Nlink != 1 {
			return false
		}
		return enc.Encode([]any{path, st.Dev, st.Ino, info.Mode(), info.Size(), info.ModTime().UnixNano()}) == nil
	}
	for _, p := range []string{root, instances, a.home()} {
		if !stamp(p, true) {
			report.Block(filepath.Base(p), "state_unreadable")
			return report
		}
	}
	marker := filepath.Join(root, ".sbx-owner")
	raw, err := rollbackRead(marker)
	if err != nil || string(raw) != "hybridbox/mac-vz/v1\n" || !stamp(marker, false) {
		report.Block("mac", "state_unreadable")
		return report
	}
	// Lima's disk subcommands are unnecessary. The private home is the
	// inventory for legacy raw disks. Local BDS disks have their own root.
	local := filepath.Join(root, ephemeralDir)
	for _, p := range []string{local, disks} {
		if missing(p) {
			_ = enc.Encode([]string{p, "absent"})
			continue
		}
		if !stamp(p, true) {
			report.Block(filepath.Base(p), "state_unreadable")
			return report
		}
	}
	if !missing(local) {
		entries, err := os.ReadDir(local)
		if err != nil {
			report.Block(ephemeralDir, "state_unreadable")
			return report
		}
		for _, e := range entries {
			report.Block(e.Name(), "ephemeral_disk_present")
		}
	}
	a.drives.Range(func(key, value any) bool {
		if value.(*managedDrive).local != nil {
			report.Block(key.(string), "ephemeral_writer_present")
		}
		return true
	})
	listing, err := a.lima(ctx, "list", "--json")
	vms, parseErr := inventory(listing)
	if err != nil || parseErr != nil {
		report.Block("lima", "inventory_unreadable")
	}
	entries, err := os.ReadDir(instances)
	if err != nil {
		report.Block("instances", "state_unreadable")
		return report
	}
	legacy := map[string]bool{}
	machines := map[string]bool{}
	ephemeral := map[string]bool{}
	for _, entry := range entries {
		id := entry.Name()
		p := a.recPath(id)
		if !protocol.ValidID(id) || !entry.IsDir() || !stamp(filepath.Dir(p), true) || !stamp(p, false) {
			report.Block(id, "record_unreadable")
			continue
		}
		var r record
		data, err := rollbackRead(p)
		if err != nil || json.Unmarshal(data, &r) != nil {
			report.Block(id, "record_unreadable")
			continue
		}
		if _, err = a.validateRecord(id, r); err != nil || !protocol.ValidID(r.Disk) || !protocol.ValidID(r.Sandbox.WorkDiskID) {
			report.Block(id, "record_unreadable")
			continue
		}
		_ = enc.Encode(data)
		if r.localEvidence() {
			report.Leases++
			ephemeral[r.Disk] = true
			if !r.EphemeralWorkDisk || !r.matchesPolicy(r.Sandbox) || !r.Deleted || r.WorkDiskState != protocol.DiskDeleted || r.AlertCode != "" || r.Unclean || r.VolumePending {
				report.Block(id, "runtime_unsettled")
			}
			if r.Allocation != nil {
				report.Block(id, "reservation_held")
			}
			if !missing(filepath.Join(a.home(), r.Name)) {
				report.Block(id, "machine_present")
			}
			continue
		}
		legacy[r.Disk] = true
		machines[r.Name] = true
	}
	entries, err = os.ReadDir(a.home())
	if err != nil {
		report.Block("lima", "state_unreadable")
		return report
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "s") && (entry.IsDir() || entry.Type()&os.ModeSymlink != 0) && !machines[entry.Name()] {
			report.Block(entry.Name(), "machine_present")
		}
	}
	entries, err = os.ReadDir(disks)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		report.Block("_disks", "state_unreadable")
		return report
	}

	for _, entry := range entries {
		name := entry.Name()
		dir := filepath.Join(disks, name)

		if !entry.IsDir() || !stamp(dir, true) {
			report.Block(name, "disk_unreadable")
			continue
		}
		leaves, err := os.ReadDir(dir)
		if err != nil {
			report.Block(name, "disk_unreadable")
			continue
		}
		for _, leaf := range leaves {
			if leaf.Name() == provenanceFile || strings.Contains(leaf.Name(), "ephemeral") {
				report.Block(name, "owner_present")
			}
		}
		if ephemeral[name] || !legacy[name] || !stamp(filepath.Join(dir, "datadisk"), false) {
			report.Block(name, "disk_unreconciled")
		}
	}
	for name, status := range vms {
		if !machines[name] || status != "Stopped" {
			report.Block(name, "machine_present")
		}
	}

	_ = enc.Encode(vms)
	held, e1 := lock.Stat()
	current, e2 := os.Lstat(filepath.Join(root, ".lock"))
	if e1 != nil || e2 != nil || !os.SameFile(held, current) || !stamp(filepath.Join(root, ".lock"), false) {
		report.Block("mac", "lock_changed")
	}
	if ctx.Err() != nil {
		report.Block("mac", "inspection_timeout")
	}
	report.Snapshot = hex.EncodeToString(h.Sum(nil))
	return report
}

// Rollback holds the existing lock across both inventories, the control
// compare-and-swap and the actual binary move. A preflight alone cannot run
// a callback. Never call InitRoot or create a missing lock during inspection.
func (a *Adapter) Rollback(ctx context.Context, expected string, compare, execute func() error) (*protocol.RollbackReport, error) {
	root := a.cfg.StateDir
	blocked := func(id, code string) (*protocol.RollbackReport, error) {
		r := new(protocol.RollbackReport)
		r.Block(id, code)
		return r, r.Err()
	}
	if !filepath.IsAbs(root) || !safeDirs(filepath.Dir(root), root) {
		return blocked("mac", "state_unreadable")
	}
	lock, _, code := openRegular(filepath.Join(root, ".lock"))
	if code != "" {
		return blocked("mac", "state_unreadable")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return blocked("mac", "lock_busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	r := a.rollbackScan(ctx, lock)
	if expected != "" && r.Snapshot != expected || expected == "" && (compare != nil || execute != nil) {
		r.Block("mac", "snapshot_changed")
	}
	if err := r.Err(); err != nil {
		return r, err
	}
	if compare != nil {
		if err := compare(); err != nil {
			return r, err
		}
	}
	check := a.rollbackScan(ctx, lock)
	if check.Snapshot != r.Snapshot {
		check.Block("mac", "snapshot_changed")
	}
	if err := check.Err(); err != nil {
		return check, err
	}
	check.Verified = expected != ""
	if execute != nil {
		return check, execute()
	}
	return check, nil
}
