package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type overlayRunner struct{ formats int }

func (o *overlayRunner) Run(_ context.Context, _ []string, _ []byte, name string, args ...string) ([]byte, error) {
	if name != "mkfs.ext4" || !strings.Contains(strings.Join(args, " "), "nodiscard") {
		return nil, errors.New("unexpected drive command")
	}
	o.formats++
	return nil, nil
}

func TestOverlayDrivesAndSeed(t *testing.T) {
	h, r, _ := panicFixture(t)
	o := &overlayRunner{}
	h.Run = o
	h.Config.UID, h.Config.GID = os.Getuid(), os.Getgid()
	h.Config.ImageDir = t.TempDir()
	h.reserveDisk = func(f *os.File, n int64) error { return f.Truncate(n) }
	var err error
	r.CoW, err = h.resolveCoW(protocol.CoWModeAuto)
	if err != nil || r.CoW != protocol.CoWModeOverlayRO {
		t.Fatal(err, r.CoW)
	}
	env := &r.Sandbox.Environment
	env.Image = filepath.Join(h.Config.ImageDir, "rootfs.ext4")
	env.Kernel = filepath.Join(h.Config.ImageDir, "kernel")
	env.KernelSHA256 = ImageDigest([]byte("kernel"))
	env.ImageSHA256 = ImageDigest([]byte("base"))
	if err = os.WriteFile(env.Image, []byte("base"), 0444); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(env.Kernel, []byte("kernel"), 0444); err != nil {
		t.Fatal(err)
	}
	dir := h.dir(r.Sandbox.ID)
	for _, key := range []string{"host_key", "host_key.pub", "user_key.pub"} {
		if err = os.WriteFile(filepath.Join(dir, key), []byte(key), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, blank := range []bool{false, true} {
		r.Blank = blank
		seed, err := seedImage(dir, r.seedID())
		if err != nil || len(seed) != 1<<20 {
			t.Fatal(err)
		}
		r.SeedSHA = ImageDigest(seed)
		if err = h.prepareDisks(t.Context(), r); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		reader := tar.NewReader(bytes.NewReader(seed))
		for {
			hdr, err := reader.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || hdr.Mode != 0600 || hdr.Typeflag != tar.TypeReg {
				t.Fatal(err)
			}
			data, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			files[hdr.Name] = string(data)
		}
		if files["authorized_keys"] != "user_key.pub" || files["host_key"] != "host_key" || files["host_key.pub"] != "host_key.pub" || blank && len(files) != 3 || !blank && (len(files) != 4 || files["sandbox-id"] != r.Sandbox.ID+"\n") {
			t.Fatal(files)
		}
		if err = runtimeutil.VerifyFile(filepath.Join(h.root(r), "seed.img"), r.SeedSHA); err != nil {
			t.Fatal(err)
		}
		calls := map[string]map[string]any{}
		for _, c := range h.bootCalls(r) {
			calls[c.path] = c.body
		}
		for _, name := range []string{"rootfs", "workspace", "overlay", "seed"} {
			drive := calls["/drives/"+name]
			if drive["is_read_only"] != (name == "rootfs" || name == "seed") || drive["rate_limiter"] == nil {
				t.Fatal(name, drive)
			}
		}
		if !strings.Contains(calls["/boot-source"]["boot_args"].(string), "hybridbox.seed="+r.SeedSHA) {
			t.Fatal("unpinned seed")
		}
	}
	if o.formats != 2 {
		t.Fatal("drive reformatted")
	}
	base, _ := os.Stat(env.Image)
	linked, _ := os.Stat(filepath.Join(h.root(r), "rootfs.ext4"))
	delta, err := os.Stat(filepath.Join(h.root(r), "rootfs-delta.ext4"))
	if err != nil || !os.SameFile(base, linked) || delta.Size() != runtimeutil.GiB || base.Mode().Perm() != 0444 {
		t.Fatal("incorrect overlay allocation")
	}
	h.kernel.device = func(path string) (string, error) {
		if strings.HasSuffix(path, "delta.ext4") {
			return "8:2", nil
		}
		return "8:1", nil
	}
	if _, err = h.ioMax(r); err == nil {
		t.Fatal("foreign delta accepted")
	}
	r.SeedSHA = strings.Repeat("0", 64)
	if err = h.prepareOverlay(t.Context(), r); err == nil {
		t.Fatal("bad seed digest accepted")
	}
}

func TestSharedWorkspaceNeverUnshares(t *testing.T) {
	h, r, _ := panicFixture(t)
	path := h.workPath(r.Sandbox.WorkDiskID)
	if err := runtimeutil.AtomicWrite(path, []byte("shared"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".shared", nil, 0600); err != nil {
		t.Fatal(err)
	}
	h.reserveDisk = func(*os.File, int64) error { t.Fatal("unshared clone"); return nil }
	if err := h.prepareWork(t.Context(), r, path, 6); err != nil {
		t.Fatal(err)
	}
	c, err := h.capacity(r.Sandbox.ID)
	if err != nil || c.CommittedDiskBytes != 6 || c.ManagedDiskBytes != 0 {
		t.Fatal(c, err)
	}
	if err := h.discardBlank(t.Context(), r); err == nil {
		t.Fatal("discarded tenant")
	}
}

type warmHost struct {
	failed    bool
	destroyed atomic.Int32
}

func (w *warmHost) Run(_ context.Context, _ []string, input []byte, bin string, args ...string) ([]byte, error) {
	if bin == "ssh" {
		return []byte(ImageDigest(input) + "  /usr/local/bin/sbx-guest-helper\n"), nil
	}
	var q Request
	if err := json.Unmarshal(input, &q); err != nil {
		return nil, err
	}
	r := Response{State: protocol.RuntimeState{ID: q.ID, State: "running", Ready: true, BootID: "boot"}}
	switch q.Action {
	case "cow":
		r.CoW = protocol.CoWModeOverlayRO
	case "capacity":
		r.Capacity = protocol.NodeCapacity{TotalVCPU: 8, TotalMemoryMiB: 16384, DiskFreeBytes: 100 << 30}
	case "create":
		if !q.Blank || q.Sandbox.Owner != "" || q.Sandbox.NetworkPolicy != nil || q.Sandbox.WorkloadIdentity != nil {
			return nil, errors.New("unsafe pool creation")
		}
	case "endpoint":
		r.Endpoint = protocol.GuestEndpoint{User: "sbx", Address: "127.0.0.1:2222", PrivateKeyPath: "/keys/one", KnownHostsPath: "/keys/pin"}
	case "inspect":
		if !strings.HasPrefix(q.ID, "warm-") {
			r.State = protocol.RuntimeState{ID: q.ID, State: "absent"}
		}
	case "claim-blank":
		r.State.ID = q.Sandbox.ID
		if w.failed {
			r.Error = "denied"
		}
	case "sweep-blanks":
	case "discard-blank":
		w.destroyed.Add(1)
	default:
		return nil, errors.New("unknown request")
	}
	return json.Marshal(r)
}

func TestWarmHostClaimAndFailure(t *testing.T) {
	for _, failed := range []bool{true, false} {
		w := &warmHost{failed: failed}
		a := New(Config{Runner: w})
		s := upgradeFixture(t)
		s.Environment.Arch = runtime.GOARCH
		if runtime.GOARCH == "amd64" {
			raw, _ := os.ReadFile(s.Environment.HelperPath)
			binary.LittleEndian.PutUint16(raw[18:], 62)
			if err := os.WriteFile(s.Environment.HelperPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		spec := protocol.WarmPoolBucket{Environment: s.Environment.ID, VCPU: 2, MemoryMiB: 2048, DiskGiB: 1, Target: 1}
		if err := a.ConfigureWarmPool(t.Context(), []protocol.WarmPoolBucket{spec}, map[string]protocol.Environment{s.Environment.ID: s.Environment}); err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(time.Second * 3)
		for a.WarmPoolStatus(t.Context()).Buckets[0].Ready == 0 {
			if time.Now().After(until) {
				t.Fatal("blank unavailable")
			}
			time.Sleep(time.Millisecond)
		}
		state, ok, err := a.ClaimWarmVM(t.Context(), s)
		if (err != nil) != failed || ok == failed || ok && state.ID != s.ID || failed && w.destroyed.Load() == 0 {
			t.Fatal(state, ok, err)
		}
		if err = a.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
