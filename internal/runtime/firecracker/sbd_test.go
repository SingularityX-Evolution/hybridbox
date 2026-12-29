package firecracker

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/sbd"
)

type driveRecorder struct {
	fail  string
	steps []string
}

func (r *driveRecorder) record(step string) error {
	r.steps = append(r.steps, step)
	if step == r.fail {
		return errors.New("injected drive failure")
	}
	return nil
}
func (r *driveRecorder) Path() string          { return "/dev/nbd1" }
func (r *driveRecorder) Done() <-chan struct{} { return nil }
func (r *driveRecorder) Disconnect() error     { return r.record("disconnect") }
func (r *driveRecorder) Close() error          { return r.record("close") }
func (r *driveRecorder) Seal(context.Context) (sbd.Digest, error) {
	return sbd.Digest{}, r.record("seal")
}

func TestSBDDriveLifecycle(t *testing.T) {
	for _, tc := range []struct {
		fail string
		seal bool
		want []string
	}{
		{"", true, []string{"attach", "serve", "disconnect", "seal", "close"}},
		{"", false, []string{"attach", "serve", "disconnect", "close"}},
		{"attach", true, []string{"attach", "close"}},
		{"serve", true, []string{"attach", "serve", "disconnect", "close"}},
		{"disconnect", true, []string{"attach", "serve", "disconnect", "close"}},
		{"seal", true, []string{"attach", "serve", "disconnect", "seal", "close"}},
	} {
		r := &driveRecorder{fail: tc.fail}
		err := runDrive(t.Context(), r, tc.seal, func() (dataDevice, error) { return r, r.record("attach") }, func(dataDevice) error { return r.record("serve") })
		if (tc.fail != "") != (err != nil) || !slices.Equal(tc.want, r.steps) {
			t.Fatal(tc.fail, err, r.steps)
		}
	}
}

func TestSBDWriteback(t *testing.T) {
	h := Helper{}
	var r fcRecord
	r.Sandbox.ID, r.Sandbox.WorkDiskID, r.Sandbox.Owner = "sandbox", "work", "owner"
	original := h.bootCalls(r)
	if err := h.startDrive(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	for _, c := range original {
		switch c.path {
		case "/drives/workspace", "/drives/rootfs":
			if c.body["cache_type"] != nil || c.body["path_on_host"] != c.path[len("/drives"):]+".ext4" {
				t.Fatal(c)
			}
		case "/drives/sbd-data":
			t.Fatal("default drive set changed")
		}
	}
	h.Config.SBDVolumes = map[string]SBDDrive{"sandbox": {Size: 4096, WorkDiskID: "work", Owner: "owner", Slots: []int{1}}}
	if _, enabled, err := h.drivePolicy(r); err != nil || !enabled {
		t.Fatal(err)
	}
	c := h.dataCall()
	if !reflect.DeepEqual(original, h.bootCalls(r)) || c.path != "/drives/sbd-data" || c.body["cache_type"] != "Writeback" || c.body["is_root_device"] != false || c.body["is_read_only"] != false || c.body["path_on_host"] != "/sbd-data" || c.body["rate_limiter"] == nil {
		t.Fatal(c)
	}
	r.Sandbox.Owner = "other"
	if _, _, err := h.drivePolicy(r); err == nil {
		t.Fatal("cross-owner binding")
	}
}

func TestSBDWorkerMarker(t *testing.T) {
	j := newJailFixture(t, "41")
	path := j.dataState(j.r)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".result", []byte("ready 41"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = j.waitDrive(t.Context(), j.r, true); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if j.waitDrive(t.Context(), j.r, true) == nil || j.waitDrive(t.Context(), j.r, false) == nil {
		t.Fatal("unconfirmed worker exit")
	}
	if err = os.WriteFile(path+".result", []byte("stopped"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = j.waitDrive(t.Context(), j.r, false); err != nil {
		t.Fatal(err)
	}
}
