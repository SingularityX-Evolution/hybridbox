package firecracker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type firewallRunner struct {
	tables string
	calls  []string
}

func (f *firewallRunner) Run(ctx context.Context, _ []string, _ []byte, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if call == "nft list tables" {
		return []byte(f.tables), nil
	}
	if strings.HasPrefix(call, "nft delete table ") {
		return nil, nil
	}
	return nil, errors.New("unexpected guest or control command")
}

func panicFixture(t *testing.T) (*Helper, fcRecord, *firewallRunner) {
	t.Helper()
	f := new(firewallRunner)
	h := &Helper{Config: HostConfig{StateDir: t.TempDir(), Firecracker: "/bin/firecracker"}, Run: f}
	s := upgradeFixture(t)
	r := fcRecord{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID)}
	if err := h.save(r); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.root(r), 0700); err != nil {
		t.Fatal(err)
	}
	return h, r, f
}

func TestPanicStopTearsDownOnlyOwnedFamilyAndPreservesWork(t *testing.T) {
	for _, family := range []string{"inet", "ip"} {
		t.Run(family, func(t *testing.T) {
			h, r, f := panicFixture(t)
			marker := filepath.Join(h.dir(r.Sandbox.ID), "network.ready")
			value := "inet:" + r.Name + "\n"
			if family == "ip" {
				value = r.Name + "\n"
				r.Sandbox.NetworkPolicy = &protocol.NetworkPolicy{AllowPublicInternet: true}
				if err := h.save(r); err != nil {
					t.Fatal(err)
				}
			}
			f.tables = "table ip sbx_" + r.Name + "\ntable inet sbx_" + r.Name + "\ntable inet sbx_unrelated\n"
			if err := os.WriteFile(marker, []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
			work := filepath.Join(h.Config.StateDir, "workdisks", r.Sandbox.WorkDiskID+".ext4")
			if err := runtimeutil.AtomicWrite(work, []byte("work"), 0600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(h.root(r), "workspace.ext4")
			if err := os.Link(work, link); err != nil {
				t.Fatal(err)
			}
			if state, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, false); err != nil || state != "isolated" {
				t.Fatal(state, err)
			}
			if !slices.Equal(f.calls, []string{"nft list tables", "nft delete table " + family + " sbx_" + r.Name}) {
				t.Fatal(f.calls)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("marker still present")
			}
			if b, _ := os.ReadFile(work); string(b) != "work" {
				t.Fatal("work was modified")
			}
			if state, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, false); err != nil || state != "stopped" {
				t.Fatal(state, err)
			}
			if _, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, true); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{work, link} {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("workdisk survived explicit deletion", p)
				}
			}
		})
	}
}

func TestPanicStopRefusesUnownedPIDNetworkAndWorkspace(t *testing.T) {
	h, r, f := panicFixture(t)
	marker := filepath.Join(h.dir(r.Sandbox.ID), "network.ready")
	pid := filepath.Join(h.root(r), "firecracker.pid")
	if err := os.WriteFile(marker, []byte("inet:other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pid, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, true); err == nil || !strings.Contains(err.Error(), "pid") {
		t.Fatal(err)
	}
	if err := os.Remove(pid); err != nil {
		t.Fatal(err)
	}
	if _, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, true); err == nil || !strings.Contains(err.Error(), "ownership") {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatal(f.calls)
	}
	work := filepath.Join(h.Config.StateDir, "workdisks", r.Sandbox.WorkDiskID+".ext4")
	if err := runtimeutil.AtomicWrite(work, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.destroyWorkspace(r); err == nil {
		t.Fatal("removed unrelated workspace")
	}
	if b, _ := os.ReadFile(work); string(b) != "other" {
		t.Fatal("workspace was modified")
	}
}

func TestPanicStopRejectsSymlinkPIDFile(t *testing.T) {
	h, r, _ := panicFixture(t)
	target := filepath.Join(t.TempDir(), "foreign")
	if err := os.WriteFile(target, []byte("99999999"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(h.root(r), "firecracker.pid")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.PanicStopLocked(context.Background(), r.Sandbox.ID, false); err == nil {
		t.Fatal("followed symlink under writable jail")
	}
}

func TestLocalMarkersBlockAdmissionWithoutDisruptingDrainEndpoints(t *testing.T) {
	h, r, _ := panicFixture(t)
	id := r.Sandbox.ID
	if err := runtimeutil.AtomicWrite(filepath.Join(h.Config.StateDir, ".drain"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if h.checkLocalStop(id, true) == nil || h.checkLocalStop(id, false) != nil {
		t.Fatal("drain admission or endpoint policy")
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(h.dir(id), "panic-stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if h.checkLocalStop(id, false) == nil {
		t.Fatal("endpoint issued after panic")
	}
}
