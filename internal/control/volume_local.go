package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Select one credential source before trimming or validating any fields.
// A partial dedicated configuration must never inherit host credentials.
func snapshotS3Credentials() bds.S3Credentials {
	read := func(prefix string) bds.S3Credentials {
		return bds.S3Credentials{
			AccessKey:    os.Getenv(prefix + "ACCESS_KEY_ID"),
			SecretKey:    os.Getenv(prefix + "SECRET_ACCESS_KEY"),
			SessionToken: os.Getenv(prefix + "SESSION_TOKEN"),
		}
	}
	c := read("HBX_SNAPSHOT_S3_")
	if c == (bds.S3Credentials{}) {
		c = read("AWS_")
	}
	c.AccessKey = strings.TrimSpace(c.AccessKey)
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	c.SessionToken = strings.TrimSpace(c.SessionToken)
	return c
}

// DefaultVolumeObjects derives only the storage transport from snapshots.
// The authenticated volume route owns the entire object key namespace.
func DefaultVolumeObjects(cfg Config) (VolumeObjectFactory, error) {
	if cfg.SnapshotStoreBucket != "" {
		region := cfg.SnapshotStoreRegion
		if region == "" {
			region = "us-east-1"
		}
		endpoint := cfg.SnapshotStoreURL
		if endpoint == "" {
			endpoint = "https://s3." + region + ".amazonaws.com"
		}
		base, err := bds.NewS3Backend(bds.S3Config{
			Endpoint: endpoint, Bucket: cfg.SnapshotStoreBucket, Region: region,
			PathStyle: true, Credentials: snapshotS3Credentials(),
		})
		if err != nil {
			return nil, errors.New("invalid snapshot S3 configuration for BDS")
		}
		return func(prefix string) (bds.ObjectBackend, error) {
			if !volumePrefix(prefix) {
				return nil, bds.ErrRange
			}
			return base.Scoped(prefix)
		}, nil
	}
	dir := filepath.Join(cfg.StateDir, "bds-objects")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private BDS object directory required")
	}
	var mu sync.Mutex
	return func(prefix string) (bds.ObjectBackend, error) {
		if !volumePrefix(prefix) {
			return nil, bds.ErrRange
		}
		return &volumeFiles{dir: dir, prefix: prefix, mu: &mu}, nil
	}, nil
}

func volumePrefix(prefix string) bool {
	p := strings.Split(prefix, "/")
	return len(p) == 3 && p[0] == "bds" && protocol.ValidID(p[1]) && protocol.ValidVolumeID(p[2])
}

// Manifest operations are never delegated to local object storage.
type volumeFiles struct {
	dir, prefix string
	mu          *sync.Mutex
}

func (*volumeFiles) Current(context.Context, string) (bds.Manifest, error) {
	return bds.Manifest{}, bds.ErrFenced
}
func (*volumeFiles) Claim(context.Context, string, uint64, uint64, bool) (bds.Manifest, error) {
	return bds.Manifest{}, bds.ErrFenced
}
func (*volumeFiles) CompareAndSwapManifest(context.Context, string, uint64, bds.Digest, bds.Digest) error {
	return bds.ErrFenced
}

func (v *volumeFiles) scope(write bool) (*os.Root, error) {
	r, err := os.OpenRoot(v.dir)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(v.prefix, "/") {
		if write {
			err = r.Mkdir(part, 0700)
			if err == nil {
				d, e := r.Open(".")
				if e != nil {
					r.Close()
					return nil, e
				}
				err = errors.Join(d.Sync(), d.Close())
			}
			if err != nil && !errors.Is(err, os.ErrExist) {
				r.Close()
				return nil, err
			}
		}
		fi, err := r.Lstat(part)
		if err != nil {
			r.Close()
			return nil, err
		}
		if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
			r.Close()
			return nil, bds.ErrCorrupt
		}
		sub, err := r.OpenRoot(part)
		r.Close()
		if err != nil {
			return nil, err
		}
		r = sub
	}
	return r, nil
}

func openBlob(r *os.Root, key bds.Digest) (*os.File, int64, error) {
	name := hex.EncodeToString(key[:])
	st, err := r.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > bds.MaxObjectBytes {
		return nil, 0, bds.ErrCorrupt
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, 0, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(current, st) || current.Size() != st.Size() {
		f.Close()
		return nil, 0, bds.ErrCorrupt
	}
	return f, st.Size(), nil
}

func (v *volumeFiles) Head(ctx context.Context, key bds.Digest) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r, err := v.scope(false)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	f, n, err := openBlob(r, key)
	if err != nil {
		return 0, err
	}
	return n, f.Close()
}

func (v *volumeFiles) GetRange(ctx context.Context, key bds.Digest, off, n int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, err := v.scope(false)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, size, err := openBlob(r, key)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if off < 0 || n <= 0 || n > size-off {
		return nil, bds.ErrRange
	}
	data := make([]byte, n)
	if _, err = f.ReadAt(data, off); err != nil {
		return nil, err
	}
	return data, ctx.Err()
}

func verifyBlob(r *os.Root, key bds.Digest, n int64) error {
	f, size, err := openBlob(r, key)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if written, e := io.Copy(h, io.LimitReader(f, n+1)); e != nil || size != n || written != n || bds.Digest(h.Sum(nil)) != key {
		return bds.ErrCorrupt
	}
	return nil
}

func (v *volumeFiles) PutImmutable(ctx context.Context, key bds.Digest, data []byte) error {
	if len(data) == 0 || len(data) > bds.MaxObjectBytes || sha256.Sum256(data) != key {
		return bds.ErrCorrupt
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := v.scope(true)
	if err != nil {
		return err
	}
	defer r.Close()
	n := int64(len(data))
	if err = verifyBlob(r, key, n); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := ".pending-" + rand.Text()
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer r.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close(), ctx.Err()); err != nil {
		return err
	}
	if err = r.Rename(tmp, hex.EncodeToString(key[:])); err != nil {
		return err
	}
	dir, err := r.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close(), verifyBlob(r, key, n))
}
