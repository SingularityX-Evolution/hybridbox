package snapshot

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	MaxPresignTTL = 15 * time.Minute
)

// ObjectStore provides presigned transfer URLs and direct GC deletion for
// snapshot manifests and encrypted chunks.
type ObjectStore interface {
	Prefix() string
	PresignPut(baseURL, objectKey string, now time.Time, ttl time.Duration, maxBytes int64) (protocol.SnapshotPresignedURL, error)
	PresignGet(baseURL, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error)
	DeleteObject(ctx context.Context, objectKey string) error
}

// ObjectReader is optionally implemented by ObjectStore backends to verify
// uploaded manifest objects and digests outside control-plane write locks (P0-1).
type ObjectReader interface {
	ReadObject(ctx context.Context, objectKey string, maxBytes int64) ([]byte, error)
}

// ValidateObjectKey ensures object keys are clean POSIX paths without traversal,
// whitespace, control characters, or empty segments.
func ValidateObjectKey(key string) error {
	if key == "" || len(key) > 1024 || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return errors.New("invalid snapshot object key")
	}
	if strings.ContainsAny(key, "\\\x00 \t\r\n") {
		return errors.New("invalid characters in snapshot object key")
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("unsafe segment in snapshot object key")
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
			if !ok {
				return errors.New("unsupported character in snapshot object key")
			}
		}
	}
	return nil
}

// JoinObjectKey joins prefix and segments into a validated object key.
func JoinObjectKey(prefix string, parts ...string) (string, error) {
	cleaned := make([]string, 0, len(parts)+1)
	if p := strings.Trim(prefix, "/"); p != "" {
		cleaned = append(cleaned, p)
	}
	for _, part := range parts {
		part = strings.Trim(part, "/")
		if part != "" {
			cleaned = append(cleaned, part)
		}
	}
	key := strings.Join(cleaned, "/")
	if err := ValidateObjectKey(key); err != nil {
		return "", err
	}
	return key, nil
}

// ValidateOriginURL verifies an HTTPS or loopback-HTTP origin URL with no credentials or fragment.
func ValidateOriginURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid snapshot endpoint URL")
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if u.Hostname() != "localhost" && (err != nil || !ip.IsLoopback()) {
			return "", errors.New("snapshot endpoint must use HTTPS (HTTP allowed only for loopback)")
		}
	} else if u.Scheme != "https" {
		return "", errors.New("snapshot endpoint must use HTTPS")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// LocalStore stores snapshot objects in a private local directory and serves
// HMAC-authenticated streaming transfers under /v1/snapshot-objects/obj/.
type LocalStore struct {
	dir        string
	prefix     string
	signingKey []byte
	root       *os.Root

	// BeforeCommit is an optional test hook invoked in servePut right before
	// atomically renaming the synced temporary file onto objectKey.
	BeforeCommit func(ctx context.Context, objectKey string)

	keyMu    sync.Mutex
	keyState map[string]*localKeyCoord
}

type localKeyCoord struct {
	inFlightPuts int
	deleting     bool
	waiters      int
	doneCh       chan struct{}
}

func (s *LocalStore) acquirePut(objectKey string) {
	s.keyMu.Lock()
	for {
		st := s.keyState[objectKey]
		if st == nil {
			st = &localKeyCoord{}
			s.keyState[objectKey] = st
		}
		if !st.deleting {
			st.inFlightPuts++
			s.keyMu.Unlock()
			return
		}
		ch := st.doneCh
		if ch == nil {
			ch = make(chan struct{})
			st.doneCh = ch
		}
		st.waiters++
		s.keyMu.Unlock()
		<-ch
		s.keyMu.Lock()
		st.waiters--
		if st.inFlightPuts == 0 && !st.deleting && st.waiters == 0 {
			delete(s.keyState, objectKey)
		}
	}
}

func (s *LocalStore) releasePut(objectKey string) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	st := s.keyState[objectKey]
	if st == nil {
		return
	}
	st.inFlightPuts--
	if st.inFlightPuts == 0 {
		if st.doneCh != nil {
			close(st.doneCh)
			st.doneCh = nil
		}
		if !st.deleting && st.waiters == 0 {
			delete(s.keyState, objectKey)
		}
	}
}

func (s *LocalStore) acquireDelete(ctx context.Context, objectKey string) error {
	s.keyMu.Lock()
	for {
		st := s.keyState[objectKey]
		if st == nil {
			st = &localKeyCoord{}
			s.keyState[objectKey] = st
		}
		if st.inFlightPuts == 0 && !st.deleting {
			st.deleting = true
			s.keyMu.Unlock()
			return nil
		}
		ch := st.doneCh
		if ch == nil {
			ch = make(chan struct{})
			st.doneCh = ch
		}
		st.waiters++
		s.keyMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			s.keyMu.Lock()
			st.waiters--
			if st.inFlightPuts == 0 && !st.deleting && st.waiters == 0 {
				delete(s.keyState, objectKey)
			}
			s.keyMu.Unlock()
			return ctx.Err()
		}
		s.keyMu.Lock()
		st.waiters--
		if st.inFlightPuts == 0 && !st.deleting && st.waiters == 0 {
			delete(s.keyState, objectKey)
		}
	}
}

func (s *LocalStore) releaseDelete(objectKey string) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	st := s.keyState[objectKey]
	if st == nil {
		return
	}
	st.deleting = false
	if st.doneCh != nil {
		close(st.doneCh)
		st.doneCh = nil
	}
	if st.inFlightPuts == 0 && st.waiters == 0 {
		delete(s.keyState, objectKey)
	}
}

// NewLocalStore initializes a private local directory store confined with os.OpenRoot.
func NewLocalStore(dir, prefix string, signingKey []byte) (*LocalStore, error) {
	if dir == "" || len(signingKey) < 32 {
		return nil, errors.New("local snapshot store requires directory and signing key")
	}
	if p := strings.Trim(prefix, "/"); p != "" {
		if err := ValidateObjectKey(p); err != nil {
			return nil, fmt.Errorf("invalid snapshot prefix: %w", err)
		}
		prefix = p
	}
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("local snapshot store path must be a real directory")
		}
		if info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("local snapshot store directory must have private 0700 permissions")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	keyCopy := append([]byte(nil), signingKey...)
	return &LocalStore{
		dir:        dir,
		prefix:     prefix,
		signingKey: keyCopy,
		root:       root,
		keyState:   make(map[string]*localKeyCoord),
	}, nil
}

func (s *LocalStore) Close() error {
	if s.root != nil {
		return s.root.Close()
	}
	return nil
}

func (s *LocalStore) Prefix() string { return s.prefix }

// ReadObject reads up to maxBytes of objectKey from the confined local root.
func (s *LocalStore) ReadObject(ctx context.Context, objectKey string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateObjectKey(objectKey); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > MaxChunkCipherBytes {
		maxBytes = MaxChunkCipherBytes
	}
	f, err := s.root.Open(objectKey)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("snapshot object exceeds read limit")
	}
	return data, nil
}

func (s *LocalStore) signObject(method, objectKey string, exp, maxBytes int64) string {
	mac := hmac.New(sha256.New, s.signingKey)
	_, _ = mac.Write([]byte("hybridbox-local-obj-v1\n"))
	_, _ = mac.Write([]byte(method))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(objectKey))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(strconv.FormatInt(exp, 10)))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(strconv.FormatInt(maxBytes, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func clampTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 || ttl > MaxPresignTTL {
		return MaxPresignTTL
	}
	return ttl
}

func (s *LocalStore) PresignPut(baseURL, objectKey string, now time.Time, ttl time.Duration, maxBytes int64) (protocol.SnapshotPresignedURL, error) {
	if err := ValidateObjectKey(objectKey); err != nil {
		return protocol.SnapshotPresignedURL{}, err
	}
	origin, err := ValidateOriginURL(baseURL)
	if err != nil {
		return protocol.SnapshotPresignedURL{}, err
	}
	if maxBytes <= 0 || maxBytes > MaxChunkCipherBytes {
		maxBytes = MaxChunkCipherBytes
	}
	expTime := now.Add(clampTTL(ttl)).UTC().Truncate(time.Second)
	if !expTime.After(now) {
		expTime = now.Add(time.Second).UTC().Truncate(time.Second)
	}
	exp := expTime.Unix()
	sig := s.signObject(http.MethodPut, objectKey, exp, maxBytes)
	q := url.Values{
		"exp":       {strconv.FormatInt(exp, 10)},
		"max_bytes": {strconv.FormatInt(maxBytes, 10)},
		"sig":       {sig},
	}
	return protocol.SnapshotPresignedURL{
		ChunkKey:  objectKey,
		Method:    http.MethodPut,
		URL:       origin + "/v1/snapshot-objects/obj/" + objectKey + "?" + q.Encode(),
		ExpiresAt: expTime,
	}, nil
}

func (s *LocalStore) PresignGet(baseURL, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error) {
	if err := ValidateObjectKey(objectKey); err != nil {
		return protocol.SnapshotPresignedURL{}, err
	}
	origin, err := ValidateOriginURL(baseURL)
	if err != nil {
		return protocol.SnapshotPresignedURL{}, err
	}
	expTime := now.Add(clampTTL(ttl)).UTC().Truncate(time.Second)
	if !expTime.After(now) {
		expTime = now.Add(time.Second).UTC().Truncate(time.Second)
	}
	exp := expTime.Unix()
	sig := s.signObject(http.MethodGet, objectKey, exp, 0)
	q := url.Values{
		"exp": {strconv.FormatInt(exp, 10)},
		"sig": {sig},
	}
	return protocol.SnapshotPresignedURL{
		ChunkKey:  objectKey,
		Method:    http.MethodGet,
		URL:       origin + "/v1/snapshot-objects/obj/" + objectKey + "?" + q.Encode(),
		ExpiresAt: expTime,
	}, nil
}

// ServeObject handles signed streaming PUT/GET transfers completely lock-free
// outside the control plane writer mutex, with atomic temp+rename writes.
func (s *LocalStore) ServeObject(w http.ResponseWriter, r *http.Request, objectKey string, now time.Time) {
	if err := ValidateObjectKey(objectKey); err != nil {
		http.Error(w, "invalid object key", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	if err != nil || exp <= 0 || now.Unix() > exp {
		http.Error(w, "presigned URL expired", http.StatusForbidden)
		return
	}
	var maxBytes int64
	if r.Method == http.MethodPut {
		maxBytes, err = strconv.ParseInt(q.Get("max_bytes"), 10, 64)
		if err != nil || maxBytes <= 0 || maxBytes > MaxChunkCipherBytes {
			http.Error(w, "invalid max_bytes", http.StatusForbidden)
			return
		}
	} else if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	expectedSig := s.signObject(r.Method, objectKey, exp, maxBytes)
	gotSig := q.Get("sig")
	if len(gotSig) != len(expectedSig) || subtle.ConstantTimeCompare([]byte(gotSig), []byte(expectedSig)) != 1 {
		http.Error(w, "invalid signature", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodGet {
		s.serveGet(w, objectKey)
		return
	}
	s.servePut(w, r, objectKey, maxBytes)
}

func (s *LocalStore) serveGet(w http.ResponseWriter, objectKey string) {
	f, err := s.root.Open(objectKey)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		http.Error(w, "object read failed", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.Error(w, "object unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *LocalStore) servePut(w http.ResponseWriter, r *http.Request, objectKey string, maxBytes int64) {
	s.acquirePut(objectKey)
	defer s.releasePut(objectKey)
	if maxBytes > MaxChunkCipherBytes {
		maxBytes = MaxChunkCipherBytes
	}
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	parent := path.Dir(objectKey)
	if parent != "." && parent != "" {
		if err := mkdirAllRoot(s.root, parent, 0700); err != nil {
			http.Error(w, "storage directory error", http.StatusInternalServerError)
			return
		}
	}
	if err := mkdirAllRoot(s.root, ".tmp", 0700); err != nil {
		http.Error(w, "storage temp directory error", http.StatusInternalServerError)
		return
	}
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		http.Error(w, "entropy error", http.StatusInternalServerError)
		return
	}
	tmpKey := ".tmp/obj-" + hex.EncodeToString(rnd[:])
	f, err := s.root.OpenFile(tmpKey, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		http.Error(w, "storage temp file error", http.StatusInternalServerError)
		return
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = s.root.Remove(tmpKey)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if err != nil {
		_ = f.Close()
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "object exceeds size limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "object upload failed", http.StatusBadRequest)
		return
	}
	if n > maxBytes {
		_ = f.Close()
		http.Error(w, "object exceeds size limit", http.StatusRequestEntityTooLarge)
		return
	}
	// For content-addressed chunk uploads, verify the final digest segment matches content.
	if isChunkObjectKey(objectKey) {
		wantDigest := path.Base(objectKey)
		gotDigest := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(gotDigest), []byte(wantDigest)) != 1 {
			_ = f.Close()
			http.Error(w, "chunk digest mismatch", http.StatusBadRequest)
			return
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		http.Error(w, "storage sync error", http.StatusInternalServerError)
		return
	}
	if err := f.Close(); err != nil {
		http.Error(w, "storage close error", http.StatusInternalServerError)
		return
	}
	if s.BeforeCommit != nil {
		s.BeforeCommit(r.Context(), objectKey)
	}
	if err := s.root.Rename(tmpKey, objectKey); err != nil {
		http.Error(w, "storage commit error", http.StatusInternalServerError)
		return
	}
	cleanup = false
	w.WriteHeader(http.StatusNoContent)
}

func (s *LocalStore) DeleteObject(ctx context.Context, objectKey string) error {
	if err := ValidateObjectKey(objectKey); err != nil {
		return err
	}
	if err := s.acquireDelete(ctx, objectKey); err != nil {
		return err
	}
	defer s.releaseDelete(objectKey)
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.root.Remove(objectKey)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func mkdirAllRoot(root *os.Root, rel string, perm os.FileMode) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if err := root.Mkdir(cur, perm); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func isChunkObjectKey(key string) bool {
	parts := strings.Split(key, "/")
	return len(parts) >= 3 && parts[len(parts)-3] == "chunks" && isHexDigest(parts[len(parts)-1])
}

// S3Config configures the pure-stdlib AWS SigV4 S3-compatible store driver.
type S3Config struct {
	EndpointURL     string
	Bucket          string
	Prefix          string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	HTTPClient      *http.Client
}

// S3Store generates AWS SigV4 presigned PUT/GET URLs (TTL <= 15m) and performs
// SigV4-authenticated DELETE requests for GC, keeping credentials strictly in memory.
type S3Store struct {
	endpoint *url.URL
	bucket   string
	prefix   string
	region   string
	access   string
	secret   string
	session  string
	client   *http.Client
}

// NewS3Store validates S3 configuration and returns a SigV4 presigning store.
func NewS3Store(cfg S3Config) (*S3Store, error) {
	origin, err := ValidateOriginURL(cfg.EndpointURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	if cfg.Bucket == "" || len(cfg.Bucket) > 63 || strings.ContainsAny(cfg.Bucket, "/\\ \t\r\n\x00") {
		return nil, errors.New("valid snapshot S3 bucket is required")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("snapshot S3 credentials are required")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}
	if strings.ContainsAny(region, "/\\ \t\r\n\x00") {
		return nil, errors.New("invalid snapshot S3 region")
	}
	prefix := strings.Trim(cfg.Prefix, "/")
	if prefix != "" {
		if err := ValidateObjectKey(prefix); err != nil {
			return nil, fmt.Errorf("invalid snapshot S3 prefix: %w", err)
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &S3Store{
		endpoint: u,
		bucket:   cfg.Bucket,
		prefix:   prefix,
		region:   region,
		access:   cfg.AccessKeyID,
		secret:   cfg.SecretAccessKey,
		session:  cfg.SessionToken,
		client:   hc,
	}, nil
}

func (s *S3Store) Prefix() string { return s.prefix }

func (s *S3Store) objectPath(objectKey string) string {
	basePath := strings.TrimRight(s.endpoint.Path, "/")
	return basePath + "/" + awsEscapePath(s.bucket) + "/" + awsEscapePath(objectKey)
}

func (s *S3Store) PresignPut(_ string, objectKey string, now time.Time, ttl time.Duration, _ int64) (protocol.SnapshotPresignedURL, error) {
	return s.presign(http.MethodPut, objectKey, now, ttl)
}

func (s *S3Store) PresignGet(_ string, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error) {
	return s.presign(http.MethodGet, objectKey, now, ttl)
}

func (s *S3Store) presign(method, objectKey string, now time.Time, ttl time.Duration) (protocol.SnapshotPresignedURL, error) {
	if err := ValidateObjectKey(objectKey); err != nil {
		return protocol.SnapshotPresignedURL{}, err
	}
	ttl = clampTTL(ttl)
	expiresSeconds := int64(ttl / time.Second)
	if expiresSeconds < 1 {
		expiresSeconds = 1
	}
	if expiresSeconds > 900 {
		expiresSeconds = 900
	}
	t := now.UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")
	scope := dateStamp + "/" + s.region + "/s3/aws4_request"
	canonicalURI := s.objectPath(objectKey)

	params := map[string]string{
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Credential":    s.access + "/" + scope,
		"X-Amz-Date":          amzDate,
		"X-Amz-Expires":       strconv.FormatInt(expiresSeconds, 10),
		"X-Amz-SignedHeaders": "host",
	}
	if s.session != "" {
		params["X-Amz-Security-Token"] = s.session
	}
	canonicalQuery := awsCanonicalQuery(params)
	canonicalHeaders := "host:" + s.endpoint.Host + "\n"
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	sigKey := awsDeriveSigningKey(s.secret, dateStamp, s.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(sigKey, []byte(stringToSign)))

	finalQuery := canonicalQuery + "&X-Amz-Signature=" + signature
	fullURL := s.endpoint.Scheme + "://" + s.endpoint.Host + canonicalURI + "?" + finalQuery
	return protocol.SnapshotPresignedURL{
		ChunkKey:  objectKey,
		Method:    method,
		URL:       fullURL,
		ExpiresAt: t.Add(time.Duration(expiresSeconds) * time.Second),
	}, nil
}

// DeleteObject executes a SigV4-authenticated HTTP DELETE against S3.
func (s *S3Store) DeleteObject(ctx context.Context, objectKey string) error {
	if err := ValidateObjectKey(objectKey); err != nil {
		return err
	}
	t := time.Now().UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")
	scope := dateStamp + "/" + s.region + "/s3/aws4_request"
	canonicalURI := s.objectPath(objectKey)
	payloadHash := sha256Hex(nil)

	headers := map[string]string{
		"host":                 s.endpoint.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if s.session != "" {
		headers["x-amz-security-token"] = s.session
	}
	headerNames := make([]string, 0, len(headers))
	for k := range headers {
		headerNames = append(headerNames, k)
	}
	slices.Sort(headerNames)
	var canonicalHeaders strings.Builder
	for _, k := range headerNames {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headers[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")
	canonicalRequest := strings.Join([]string{
		http.MethodDelete,
		canonicalURI,
		"",
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	sigKey := awsDeriveSigningKey(s.secret, dateStamp, s.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(sigKey, []byte(stringToSign)))

	targetURL := s.endpoint.Scheme + "://" + s.endpoint.Host + canonicalURI
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if s.session != "" {
		req.Header.Set("X-Amz-Security-Token", s.session)
	}
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", s.access, scope, signedHeaders, signature))

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("S3 object delete failed with status %d", resp.StatusCode)
}

// ReadObject fetches up to maxBytes of objectKey from S3 using a short-lived presigned GET.
func (s *S3Store) ReadObject(ctx context.Context, objectKey string, maxBytes int64) ([]byte, error) {
	if err := ValidateObjectKey(objectKey); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > MaxChunkCipherBytes {
		maxBytes = MaxChunkCipherBytes
	}
	signed, err := s.PresignGet("", objectKey, time.Now().UTC(), 2*time.Minute)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, signed.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("S3 object read failed with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("snapshot object exceeds read limit")
	}
	return data, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func awsDeriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func awsCanonicalQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, awsEncode(k, false)+"="+awsEncode(params[k], false))
	}
	return strings.Join(parts, "&")
}

func awsEscapePath(p string) string {
	return awsEncode(p, true)
}

func awsEncode(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}
