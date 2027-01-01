package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/bdswire"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// VolumeObjectFactory receives a canonical, server-derived prefix. The
// controller owns the transport and the bucket credentials.
type VolumeObjectFactory func(prefix string) (bds.ObjectBackend, error)

func LoadVolumeObjects(path string) (VolumeObjectFactory, error) {
	invalid := errors.New("invalid private BDS object configuration")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	defer clear(data)
	if len(data) > 65536 {
		return nil, invalid
	}
	if err != nil {
		return nil, invalid
	}
	var opts struct {
		Endpoint, Region, Bucket string
		PathStyle                bool
		Credentials              bds.S3Credentials
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&opts) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	base, err := bds.NewS3Backend(bds.S3Config{Endpoint: opts.Endpoint, Region: opts.Region, Bucket: opts.Bucket, PathStyle: opts.PathStyle, Credentials: opts.Credentials})
	if err != nil {
		return nil, invalid
	}
	return func(prefix string) (bds.ObjectBackend, error) { return base.Scoped(prefix) }, nil
}

// Start with the dispatcher lock held. Successful admission returns with
// it released. The caller must defer finish before doing any object I/O.
func (s *Server) volumeIOSlot(ctx context.Context, authorize func() error) (finish func(), err error) {
	if s.objectSlots == nil {
		s.objectSlots = make(chan struct{}, 4)
	}
	slots := s.objectSlots
	s.mu.Unlock()
	select {
	case slots <- struct{}{}:
	default:
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			s.mu.Lock()
			return nil, ctx.Err()
		}
		s.mu.Lock()
		if err := authorize(); err != nil {
			<-slots
			return nil, err
		}
		s.mu.Unlock()
	}
	return func() { <-slots; s.mu.Lock() }, nil
}

// Check the proposed immutable objects outside SQL and the dispatcher lock.
// The committing transaction repeats the full binding and head comparison.
func (s *Server) verifyVolumePublication(ctx context.Context, a actor, id, action string, q protocol.VolumeLeaseRequest) (*bds.Manifest, error) {
	if s.cfg.VolumeObjects == nil {
		// Keep the legacy externally verified root CAS for metadata-only
		// deployments. It may never append or discard a recovery suffix.
		if action == "wal" || q.NewLog != nil {
			return nil, volumeConflict()
		}
		return nil, nil
	}
	var before bds.Manifest
	authorize := func() error {
		return s.tx(func(tx *storeTx) error {
			v, lease, _, err := s.writerBinding(tx, a, id, q)
			if err != nil {
				return err
			}
			if !activeVolume(v, a.node.ID, lease, q, s.now()) || q.ExpectedParentRoot == nil || *q.ExpectedParentRoot != v.Root {
				return volumeConflict()
			}
			before, err = bdswire.Manifest(v)
			if err != nil {
				return volumeConflict()
			}
			if (q.ExpectedLogTip == nil && before.Recovery.Count != 0) ||
				(q.ExpectedLogTip != nil && *q.ExpectedLogTip != bdswire.Encode(before.Recovery.Tip())) {
				return volumeConflict()
			}
			return nil
		})
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	var next bds.RecoveryHead
	var root bds.Digest
	var err error
	if action == "wal" {
		if q.RecoveryVersion != bdswire.RecoveryVersion || q.ExpectedLogTip == nil || q.NewRoot != "" || q.NewLog == nil {
			return nil, volumeConflict()
		}
		next, err = bdswire.ParseLog(q.NewLog, q.WriterEpoch)
	} else {
		if q.NewLog != nil || q.NewRoot == *q.ExpectedParentRoot {
			return nil, volumeConflict()
		}
		root, err = bdswire.Decode(q.NewRoot)
	}
	if err != nil {
		return nil, volumeConflict()
	}
	finish, err := s.volumeIOSlot(ctx, authorize)
	if err != nil {
		return nil, err
	}
	defer finish()
	objects, err := s.cfg.VolumeObjects(strings.Join([]string{"bds", a.project, id}, "/"))
	if err != nil || objects == nil {
		return nil, fail(502, "object_error", "object service unavailable")
	}
	if action == "wal" {
		err = bds.VerifyRecoveryAppend(ctx, objects, before, next)
	} else {
		err = bds.VerifyChild(ctx, objects, before, root)
	}
	if errors.Is(err, bds.ErrCorrupt) || errors.Is(err, bds.ErrConflict) || errors.Is(err, os.ErrNotExist) {
		return nil, volumeConflict()
	}
	if err != nil {
		return nil, fail(502, "object_error", "object service unavailable")
	}
	return &before, nil
}

func (s *Server) volumeObject(w http.ResponseWriter, r *http.Request, a actor, id, key string) error {
	if !protocol.ValidID(a.project) || key == "" || !protocol.ValidVolumeRoot(key) || s.cfg.VolumeObjects == nil {
		return volumeNotFound()
	}
	var digest bds.Digest
	if _, err := hex.Decode(digest[:], []byte(key)); err != nil {
		return volumeNotFound()
	}
	var q protocol.VolumeLeaseRequest
	hdr := r.Header.Values(bds.LeaseHeader)
	if len(hdr) != 1 || len(hdr[0]) > 1024 || json.Unmarshal([]byte(hdr[0]), &q) != nil ||
		!protocol.ValidID(q.InstanceID) || !protocol.ValidID(q.SandboxID) || q.NodeLeaseEpoch < 1 {
		return volumeConflict()
	}
	volumeCapabilities(r, &q)
	authorize := func() error {
		return s.tx(func(tx *storeTx) error {
			v, l, _, err := s.writerBinding(tx, a, id, q)
			if err != nil {
				return err
			}
			if !activeVolume(v, a.node.ID, l, q, s.now()) {
				return volumeConflict()
			}
			return nil
		})
	}
	if err := authorize(); err != nil {
		return err
	}
	var start, end int64
	switch r.Method {
	case "PUT":
		if r.ContentLength <= 0 || r.ContentLength > bds.MaxObjectBytes || len(r.Header.Values("If-None-Match")) != 1 || r.Header.Get("If-None-Match") != "*" {
			return fail(400, "invalid_object", "bounded conditional PUT required")
		}
	case "GET":
		val := r.Header.Get("Range")
		if len(r.Header.Values("Range")) != 1 {
			return fail(416, "invalid_range", "one range required")
		}
		if _, err := fmt.Sscanf(val, "bytes=%d-%d", &start, &end); err != nil || start < 0 || end < start || end >= bds.MaxObjectBytes || val != fmt.Sprintf("bytes=%d-%d", start, end) {
			return fail(416, "invalid_range", "invalid object range")
		}
	case "HEAD":
	default:
		// Reclamation requires a reachability proof. No node can delete blobs.
		return fail(405, "method", "unsupported object operation")
	}
	// Bound the aggregate buffer footprint. Never hold the dispatcher lock
	// across a request body, object service I/O or a slow response writer.
	finish, err := s.volumeIOSlot(r.Context(), authorize)
	if err != nil {
		return err
	}
	defer finish()
	recheck := func() error { s.mu.Lock(); defer s.mu.Unlock(); return authorize() }
	serviceError := fail(502, "object_error", "object service unavailable")
	prefix := strings.Join([]string{"bds", a.project, id}, "/")
	objects, err := s.cfg.VolumeObjects(prefix)
	if err != nil || objects == nil {
		return serviceError
	}
	// The scoped wrapper sits inside both lease checks. Publication
	// readback must reach the authoritative store even on a cache hit.
	objects = s.cfg.VolumeCache.Wrap(objects, prefix)
	ctx := r.Context()
	if r.Header.Get("Cache-Control") == "no-cache" {
		ctx = bds.RequireOrigin(ctx)
	}
	var data []byte
	var size int64
	switch r.Method {
	case "PUT":
		data, err = io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
		if err != nil || int64(len(data)) != r.ContentLength || sha256.Sum256(data) != digest {
			return fail(400, "invalid_object", "object digest or length mismatch")
		}
		if err = recheck(); err != nil {
			return err
		}
		err = objects.PutImmutable(ctx, digest, data)
	case "GET", "HEAD":
		// S3 returns the exact object length in Content-Range. Forward that
		// validated total without probing the same object before every GET.
		if reader, ok := objects.(bds.SizedRangeReader); ok && r.Method == "GET" {
			data, size, err = reader.GetRangeWithSize(ctx, digest, start, end-start+1)
			if errors.Is(err, bds.ErrRange) {
				return fail(416, "invalid_range", "object bounds exceeded")
			}
			if err != nil || size <= end || size > bds.MaxObjectBytes || int64(len(data)) != end-start+1 {
				return serviceError
			}
			break
		}
		size, err = objects.Head(ctx, digest)
		if r.Method == "HEAD" && errors.Is(err, os.ErrNotExist) {
			if err = recheck(); err != nil {
				return err
			}
			// Only a successful, scoped absence probe permits an immutable PUT.
			w.WriteHeader(http.StatusNoContent)
			return nil
		}
		if err != nil || size <= 0 || size > bds.MaxObjectBytes {
			return serviceError
		}
		if r.Method == "GET" {
			if end >= size {
				return fail(416, "invalid_range", "object bounds exceeded")
			}
			data, err = objects.GetRange(ctx, digest, start, end-start+1)
			if int64(len(data)) != end-start+1 {
				return serviceError
			}
		}
	}
	if err != nil {
		return serviceError
	}
	// An expired in-flight PUT can leave only an immutable orphan. It cannot
	// advance the catalog head or be acknowledged to the superseded writer.
	if err = recheck(); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	switch r.Method {
	case "PUT":
		w.WriteHeader(204)
	case "HEAD":
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(200)
	case "GET":
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
		w.WriteHeader(206)
		_, _ = w.Write(data)
	}
	return nil
}

// Keep the ordinary JSON request limit even on neighboring volume routes.
func requestBodyLimit(r *http.Request) int64 {
	if strings.HasPrefix(r.URL.Path, "/v1/storage-") || r.URL.Path == "/v1/nodes/self/storage-credentials" {
		return protocol.MaxStorageRequest
	}
	const prefix = "/v1/nodes/self/volumes/"
	if r.Method == "PUT" && r.URL.RawPath == "" && strings.HasPrefix(r.URL.Path, prefix) {
		id, key, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/objects/")
		if ok && protocol.ValidVolumeID(id) && key != "" && protocol.ValidVolumeRoot(key) {
			return bds.MaxObjectBytes
		}
	}
	return 1 << 20
}
