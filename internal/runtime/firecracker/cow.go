package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

var _ protocol.CoWRuntime = (*Adapter)(nil)

func (a *Adapter) ConfigureCoW(ctx context.Context, mode protocol.CoWMode) (protocol.CoWMode, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !protocol.ValidCoWMode(mode) {
		return "", errors.New("invalid disk mode")
	}
	if mode != protocol.CoWModeCopy {
		r, err := a.call(ctx, Request{Action: "cow", CoW: mode})
		if err != nil {
			return "", err
		}
		if !protocol.ValidCoWMode(r.CoW) || r.CoW == protocol.CoWModeAuto || mode != protocol.CoWModeAuto && mode != r.CoW {
			return "", errors.New("invalid disk capability response")
		}
		mode = r.CoW
	}
	a.cow.Store(mode)
	return mode, nil
}
func (a *Adapter) mode() protocol.CoWMode {
	mode, _ := a.cow.Load().(protocol.CoWMode)
	return mode
}

func (h *Helper) probeVolume() error {
	f, err := os.CreateTemp(h.Config.StateDir, ".drive-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = blockDevice(f.Name()); err != nil {
		return err
	}
	alias := f.Name() + ".link"
	if err = os.Link(f.Name(), alias); err != nil {
		return err
	}
	return os.Remove(alias)
}

func (h *Helper) resolveCoW(mode protocol.CoWMode) (protocol.CoWMode, error) {
	if mode == "" || mode == protocol.CoWModeCopy {
		return protocol.CoWModeCopy, nil
	}
	if !protocol.ValidCoWMode(mode) {
		return "", errors.New("invalid disk mode")
	}
	state, e1 := os.Stat(h.Config.StateDir)
	images, e2 := os.Stat(h.Config.ImageDir)
	if e1 != nil || e2 != nil || state.Sys().(*syscall.Stat_t).Dev != images.Sys().(*syscall.Stat_t).Dev {
		if mode == protocol.CoWModeAuto {
			return protocol.CoWModeCopy, nil
		}
		return "", errors.New("overlay requires images on the state volume")
	}
	if mode == protocol.CoWModeReflink {
		if err := runtimeutil.ProbeClone(h.Config.StateDir); err != nil {
			return "", err
		}
		return mode, nil
	}
	return protocol.CoWModeOverlayRO, nil
}

func (r fcRecord) overlay() bool {
	return r.CoW == protocol.CoWModeOverlayRO || r.CoW == protocol.CoWModeReflink
}

const seedSize = 1 << 20

// The boot command line pins SHA-256 of the entire padded raw device,
// including the canonical end of archive and every unused sector.
func seedImage(dir, id string) ([]byte, error) {
	if id != "" && !protocol.ValidID(id) {
		return nil, errors.New("invalid seed identity")
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, name := range []string{"host_key", "host_key.pub", "authorized_keys", "sandbox-id"} {
		var data []byte
		if name == "sandbox-id" {
			if id == "" {
				continue
			}
			data = []byte(id + "\n")
		} else {
			src := name
			if src == "authorized_keys" {
				src = "user_key.pub"
			}
			var err error
			data, err = os.ReadFile(filepath.Join(dir, src))
			if err != nil || len(data) == 0 || len(data) > 16384 {
				return nil, errors.New("invalid seed key material")
			}
		}
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	raw := make([]byte, seedSize)
	if copy(raw, buf.Bytes()) != buf.Len() {
		return nil, errors.New("oversized seed")
	}
	return raw, nil
}

func (h *Helper) prepareOverlay(ctx context.Context, r fcRecord) error {
	image := r.Sandbox.Environment.Image
	root := h.root(r)
	base := filepath.Join(root, "rootfs.ext4")
	src, err := os.Lstat(image)
	if err != nil || !src.Mode().IsRegular() || src.Mode().Perm()&0004 == 0 || src.Mode().Perm()&0022 != 0 {
		return errors.New("base must be a readable protected regular file")
	}
	if err = os.Link(image, base); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	link, err := os.Lstat(base)
	if err != nil || !os.SameFile(link, src) {
		return errors.New("shared base changed")
	}
	delta := filepath.Join(root, "rootfs-delta.ext4")
	if err = h.ensureWorkDisk(ctx, delta, runtimeutil.GiB); err != nil {
		return err
	}
	if err = os.Chown(delta, h.Config.UID, h.Config.GID); err != nil {
		return err
	}
	if r.Origin != "" && !r.Blank {
		return nil
	}
	data, err := seedImage(h.dir(r.Sandbox.ID), r.seedID())
	if err != nil {
		return err
	}
	if ImageDigest(data) != r.SeedSHA {
		return errors.New("seed identity changed")
	}
	seed := filepath.Join(root, "seed.img")
	if err = runtimeutil.AtomicWrite(seed, data, 0400); err != nil {
		return err
	}
	return os.Chown(seed, h.Config.UID, h.Config.GID)
}
func (r fcRecord) seedID() string {
	if r.Blank {
		return ""
	}
	return r.Sandbox.ID
}

func (h *Helper) prepareWork(ctx context.Context, r fcRecord, work string, size int64) error {
	marker := work + ".shared"
	_, err := os.Lstat(marker)
	if err == nil {
		info, err := os.Lstat(work)
		if err == nil {
			if !info.Mode().IsRegular() || info.Size() != size {
				return errors.New("invalid cloned workspace")
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err = os.Lstat(work); r.CoW != protocol.CoWModeReflink || !errors.Is(err, os.ErrNotExist) {
		return h.ensureWorkDisk(ctx, work, size)
	}
	// Only clone a pristine node-owned cache, never a retained tenant disk.
	cache := filepath.Join(h.Config.StateDir, "templates", fmt.Sprintf("blank-%d.ext4", size))
	if err = os.MkdirAll(filepath.Dir(cache), 0700); err != nil {
		return err
	}
	if _, err = os.Lstat(cache); errors.Is(err, os.ErrNotExist) {
		c, err := h.capacity(r.Sandbox.ID)
		if err != nil {
			return err
		}
		if err = checkAdmission(h.limits(), h.vmLimits(), c, r.Sandbox.Resources, 2*size); err != nil {
			return err
		}
		if err = h.ensureWorkDisk(ctx, cache, size); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	info, err := os.Lstat(cache)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return errors.New("invalid workspace template")
	}
	if err = runtimeutil.AtomicWrite(marker, []byte("shared\n"), 0600); err != nil {
		return err
	}
	if err = runtimeutil.SyncDir(filepath.Dir(work)); err != nil {
		return err
	}
	if err = runtimeutil.CloneDisk(cache, work); err != nil {
		return err
	}
	return runtimeutil.SyncDir(filepath.Dir(work))
}
