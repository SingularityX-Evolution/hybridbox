package egress

import (
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Read an atomically published regular file only. Reject symlink ancestors
// too, and check permissions, owner, size and type against the open fd.
func readLocalFile(path string, dst any) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errUnavailable
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return errUnavailable
	}
	f := os.NewFile(uintptr(fd), "locality")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0037 != 0 || st.Nlink != 1 || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || st.Size <= 0 || st.Size >= 4096 {
		return errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil || int64(len(raw)) != st.Size || json.Unmarshal(raw, dst) != nil {
		return errUnavailable
	}
	return nil
}

// ConfigureLocality is called once before Run on a dedicated, managed
// egress-only instance. A listener cannot double as a general proxy.
func (d *Daemon) ConfigureLocality(mapping, proof, anchor string) error {
	id, addr, err := localAddress(mapping)
	if err != nil || !d.Managed || d.Upstream != nil || d.LocalityProbe != nil || len(d.Endpoints) != 0 || !filepath.IsAbs(proof) || filepath.Clean(proof) != proof || proof == anchor {
		return errUnavailable
	}
	r := &localRoute{id: id, address: addr, proofFile: proof}
	if readLocalFile(anchor, &r.anchor) != nil || r.anchor.Endpoint != id {
		return errUnavailable
	}
	for _, s := range []string{r.anchor.Exit, r.anchor.DNS} {
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() || !publicAddress(a) {
			return errUnavailable
		}
	}
	d.local = r
	d.Endpoints = []string{id}
	d.LocalityProbe = func(ctx context.Context, endpoint string, gen int64) (LocalityProof, error) {
		var p observation
		if ctx.Err() != nil || readLocalFile(r.proofFile, &p) != nil {
			return LocalityProof{}, errUnavailable
		}
		return r.verify(p, endpoint, gen, time.Now())
	}
	return nil
}
