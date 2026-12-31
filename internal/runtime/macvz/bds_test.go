package macvz

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type nativeRunner struct {
	*fakeRunner
	endpoint string
	mount    string
	fail     bool
}

func (r *nativeRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	if len(args) == 1 && args[0] == "--hbx-vz-nbd" {
		return []byte("hbx-vz-nbd-v1\n"), nil
	}
	if name == "/usr/bin/sw_vers" {
		return []byte("14.0"), nil
	}
	if name == "/usr/bin/sandbox-exec" && args[0] == "-f" {
		for _, s := range env {
			if strings.HasPrefix(s, "HBX_VZ_NBD=") {
				r.endpoint = strings.TrimPrefix(s, "HBX_VZ_NBD=")
			}
		}
	}
	if name == "ssh" && strings.Contains(args[len(args)-1], "blockdev") {
		r.mount = args[len(args)-1]
		if r.fail {
			return nil, errors.New("mount failed")
		}
	}
	return r.fakeRunner.Run(ctx, env, input, name, args...)
}

type mockVolume struct {
	*bds.Volume
	sealed bool
}

func (d *mockVolume) Hibernate(ctx context.Context) error {
	_, err := d.SealAndClose(ctx)
	d.sealed = err == nil
	return err
}
func (d *mockVolume) Size() uint64        { return 1 << 30 }
func (d *mockVolume) CanInitialize() bool { return true }

func TestManagedWorkspace(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("Apple silicon adapter")
	}
	for _, mode := range []string{"seal", "abandon", "mount-failed"} {
		t.Run(mode, func(t *testing.T) {
			a, f, s := fixture(t)
			defer a.Close()
			ctx := t.Context()
			if a.Probe(ctx).BDS {
				t.Fatal("unpatched binary advertised BDS")
			}
			r := &nativeRunner{fakeRunner: f, fail: mode == "mount-failed"}
			a.run, a.cfg.LimaBinary = r, "/usr/bin/true"
			s.VolumeID, s.VolumeWriterEpoch = "vol-data", 1
			if !a.Probe(ctx).BDS {
				t.Fatal("capability not detected")
			}
			if _, ok, err := a.ClaimWarmVM(ctx, s); err != nil || ok {
				t.Fatal("warm pool selected")
			}
			if allocationDiskBytes(s, true) != 5*gib+volumeBudget || allocationDiskBytes(s, false) != volumeBudget {
				t.Fatal("incorrect disk reservation")
			}
			fence := bds.NewLeaseFence(1, time.Minute)
			engine, err := bds.Open(ctx, bds.Options{Directory: t.TempDir(), VolumeID: s.VolumeID, Size: 1 << 30, WriterEpoch: 1, Create: true, Backend: bds.NewMemoryBackend(), Fence: fence})
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			d := &mockVolume{Volume: engine}
			launch := WithVolume(ctx, ctx, s, func() (RemoteSession, error) { return d, nil })
			state, err := a.Create(launch, s)
			if mode == "mount-failed" {
				if err == nil || f.state != "Stopped" || !d.sealed {
					t.Fatal("failed launch left a live writer", err)
				}
				return
			}
			if err != nil || !state.Ready || !strings.HasPrefix(r.endpoint, "nbd://127.0.0.1:") || !strings.Contains(r.mount, "mkfs.ext4") {
				t.Fatal("launch", state, err)
			}
			rec, err := a.read(s.ID)
			if err != nil || !rec.VolumePending {
				t.Fatal("no pending writer")
			}
			if _, err = os.Stat(filepath.Join(a.home(), "_disks", rec.Disk)); !os.IsNotExist(err) {
				t.Fatal("local data disk")
			}
			for _, name := range []string{"record.json", "network.sb"} {
				raw, err := os.ReadFile(filepath.Join(rec.Dir, name))
				if err != nil || strings.Contains(string(raw), r.endpoint) {
					t.Fatal("unsafe record", name, err)
				}
			}
			if mode == "abandon" {
				drive, _ := a.drives.Load(s.ID)
				fence.Revoke()
				select {
				case <-drive.(*managedDrive).listener.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("listener still live")
				}
				if _, err = a.Endpoint(ctx, s.ID); err == nil {
					t.Fatal("endpoint after lease loss")
				}
				if _, err = a.Stop(ctx, s.ID, true); !errors.Is(err, bds.ErrFenced) || d.sealed {
					t.Fatal("reported clean handoff", err)
				}
				// Force deletion to observe a retired listener before the
				// asynchronous watcher can remove the entry by identity.
				retired := *drive.(*managedDrive)
				a.drives.Store(s.ID, &retired)
			} else {
				state, err = a.Stop(ctx, s.ID, false)
				if err != nil || state.State != "stopped" || !d.sealed {
					t.Fatal("stop", state, err)
				}
			}
			if err = a.DeleteCompute(ctx, s.ID); err != nil {
				t.Fatal(err)
			}
			if err = a.DeleteCompute(ctx, s.ID); err != nil {
				t.Fatal("terminal replay", err)
			}
			if mode == "abandon" && d.sealed {
				t.Fatal("published a retired writer on delete")
			}
		})
	}
}

func TestManagedDiskPolicy(t *testing.T) {
	if drivePolicy(61000, 62000) != SeatbeltPolicy(61000)+"(allow network-outbound (remote tcp4 \"localhost:62000\"))\n" {
		t.Fatal("unexpected egress exception")
	}
	s := protocol.Sandbox{VolumeID: "vol-data", Resources: protocol.Resources{DiskGiB: 800}}
	if allocationDiskBytes(s, true) != 5*gib+320<<20 {
		t.Fatal("unbounded workspace reservation")
	}
}
