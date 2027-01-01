package bds

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// S3Credentials are retrieved for every attempt. Provider and transport
// errors are intentionally opaque at the storage boundary.
type S3Credentials struct{ AccessKey, SecretKey, SessionToken string }
type S3Config struct {
	Endpoint, Region, Bucket, Prefix string
	PathStyle                        bool
	Credentials                      S3Credentials
	Provider                         func(context.Context) (S3Credentials, error)
	ManifestStore                    ManifestStore
	Timeout, RetryCap                time.Duration
}

// Use a dedicated prefix per volume with native head transactions. A custom
// ManifestStore owns the entire namespace's head and reclamation policy.
type S3Backend struct {
	cfg       S3Config
	base      url.URL
	prefix    string
	transport http.RoundTripper
}

var errS3 = errors.New("bds: object service request failed")

func NewS3Backend(cfg S3Config) (*S3Backend, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		cfg.Region == "" || cfg.Bucket == "" || strings.ContainsAny(cfg.Region+cfg.Bucket, "/\\ \t\r\n?#@:") || cfg.Timeout < 0 || cfg.RetryCap < 0 {
		return nil, ErrRange
	}
	for _, label := range strings.Split(cfg.Bucket, ".") {
		if len(label) == 0 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return nil, ErrRange
		}
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	// Never sign an authority that HTTP will rewrite (an empty port,
	// a scoped IPv6 address or a non-ASCII name needing IDNA conversion).
	if strings.HasSuffix(u.Host, ":") || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789-._:") != "" {
		return nil, ErrRange
	}
	ip := net.ParseIP(host)
	if strings.Contains(host, ":") && (ip == nil || !strings.HasPrefix(u.Host, "[")) {
		return nil, ErrRange
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || port[0] == '0' {
			return nil, ErrRange
		}
		if port == "443" {
			port = ""
		}
	}
	if !cfg.PathStyle && (ip != nil || strings.Contains(cfg.Bucket, ".")) {
		return nil, ErrRange
	}
	if cfg.Provider == nil && (cfg.Credentials.AccessKey == "" || cfg.Credentials.SecretKey == "") {
		return nil, ErrRange
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.RetryCap == 0 {
		cfg.RetryCap = 2 * time.Second
	}
	cfg.RetryCap = min(cfg.RetryCap, 10*time.Second)
	cfg.Timeout = min(cfg.Timeout, 2*time.Minute)
	u.Path = ""
	if cfg.PathStyle {
		u.Path = "/" + cfg.Bucket
	} else {
		host = cfg.Bucket + "." + host
	}
	u.Host = host
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	}
	prefix := strings.Trim(cfg.Prefix, "/")
	if prefix != "" {
		for _, part := range strings.Split(prefix, "/") {
			if part == "." || part == ".." || part == "" {
				return nil, ErrRange
			}
		}
		prefix += "/"
	}
	return &S3Backend{cfg: cfg, base: *u, prefix: prefix, transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8, DisableCompression: true,
	}}, nil
}

// CloseIdleConnections retires the dedicated connection pool after a session.
func (b *S3Backend) CloseIdleConnections() {
	if t, ok := b.transport.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

func mac(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func signS3(r *http.Request, c S3Credentials, region string, now time.Time, hash string) {
	stamp := now.UTC().Format("20060102T150405Z")
	date := stamp[:8]
	r.Header.Set("X-Amz-Date", stamp)
	r.Header.Set("X-Amz-Content-Sha256", hash)
	if c.SessionToken != "" {
		r.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	names := []string{"host"}
	for k := range r.Header {
		names = append(names, strings.ToLower(k))
	}
	slices.Sort(names)
	var canonical strings.Builder
	for _, k := range names {
		v := r.Header.Get(k)
		if k == "host" {
			v = r.URL.Host
		}
		canonical.WriteString(k + ":" + strings.Join(strings.Fields(v), " ") + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, canonical.String(), signed, hash}, "\n")
	scope := date + "/" + region + "/s3/aws4_request"
	message := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + objectName(sha256.Sum256([]byte(request)))
	key := mac(mac(mac(mac([]byte("AWS4"+c.SecretKey), date), region), "s3"), "aws4_request")
	signature := hex.EncodeToString(mac(key, message))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}

func retryDelay(header string, attempt int, cap time.Duration) time.Duration {
	delay := time.Duration(rand.Int64N(int64(min(cap, 100*time.Millisecond<<attempt))))
	if n, err := strconv.ParseUint(header, 10, 64); err == nil {
		if n > uint64(cap/time.Second) {
			return cap
		}
		delay = max(delay, time.Duration(n)*time.Second)
	} else if when, err := http.ParseTime(header); err == nil {
		delay = max(delay, time.Until(when))
	}
	return min(delay, cap)
}

type s3Reply struct {
	dispatched bool // even an error after RoundTrip begins can have side effects
	size       int64
	header     http.Header
	body       []byte
}

// RoundTrip never follows redirects. Never return the request, response
// message, provider error, body diagnostics or a wrapped transport error.
func (b *S3Backend) request(ctx context.Context, method, key string, query url.Values, headers http.Header, data []byte, limit int64) (s3Reply, error) {
	var result s3Reply
	u := b.base
	if key != "" {
		u.Path += "/" + b.prefix + key
	}
	if u.Path == "" {
		u.Path = "/"
	}
	// S3 preserves slashes and escapes every non-unreserved byte.
	u.RawPath = strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(u.Path), "+", "%20"), "%2F", "/")
	u.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	hash := objectName(sha256.Sum256(data))
	ctx, cancel := context.WithTimeout(ctx, b.cfg.Timeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		if err := checkGuard(ctx); err != nil {
			return result, err
		}
		cred := b.cfg.Credentials
		var err error
		if b.cfg.Provider != nil {
			cred, err = b.cfg.Provider(ctx)
		}
		if err != nil || cred.AccessKey == "" || cred.SecretKey == "" {
			return result, errS3
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
		if err != nil {
			return result, errS3
		}
		if headers != nil {
			req.Header = headers.Clone()
		}
		signS3(req, cred, b.cfg.Region, time.Now(), hash)
		if err = checkGuard(ctx); err != nil {
			return result, err
		}
		result.dispatched = true
		resp, err := b.transport.RoundTrip(req)
		if err != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			return result, errS3
		}
		code := resp.StatusCode
		transient := code == 429 || code >= 500 && code <= 599
		if transient || code == 404 || code == 409 || code == 412 {
			// Keep small error responses reusable without trusting body size.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		}
		if transient && attempt < 3 && method != "DELETE" {
			resp.Body.Close()
			select {
			case <-ctx.Done():
				return result, ctx.Err()
			case <-time.After(retryDelay(resp.Header.Get("Retry-After"), attempt, b.cfg.RetryCap)):
				continue
			}
		}
		defer resp.Body.Close()
		switch code {
		case 404:
			return result, os.ErrNotExist
		case 409, 412:
			return result, ErrConflict
		case http.StatusRequestedRangeNotSatisfiable:
			return result, ErrRange
		case 200, 204, 206:
		default:
			return result, errS3
		}
		out := result
		out.size, out.header = resp.ContentLength, resp.Header
		if method == "GET" {
			if (headers.Get("Range") != "" && code != 206) || (headers.Get("Range") == "" && code != 200) || resp.ContentLength > limit || resp.Header.Get("Content-Encoding") != "" {
				return result, ErrCorrupt
			}
			out.body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
			if err != nil || int64(len(out.body)) > limit || (out.size >= 0 && int64(len(out.body)) != out.size) {
				return result, ErrCorrupt
			}
		} else if code != 200 && !(method == "DELETE" && code == 204) {
			return result, errS3
		}
		return out, nil
	}
}

func blobKey(k Digest) string { return "objects/" + objectName(k) }
func (b *S3Backend) Head(ctx context.Context, k Digest) (int64, error) {
	r, err := b.request(ctx, "HEAD", blobKey(k), nil, nil, nil, 0)
	if err != nil {
		return 0, err
	}
	if r.size <= 0 || r.size > maxObject {
		return 0, ErrCorrupt
	}
	return r.size, nil
}

func (b *S3Backend) GetRange(ctx context.Context, k Digest, off, n int64) ([]byte, error) {
	return checkedRange(ctx, b, k, off, n)
}

func (b *S3Backend) GetRangeWithSize(ctx context.Context, k Digest, off, n int64) ([]byte, int64, error) {
	if off < 0 || n <= 0 || n > maxObject || off > maxObject-n {
		return nil, 0, ErrRange
	}
	interval := fmt.Sprintf("%d-%d", off, off+n-1)
	r, err := b.request(ctx, "GET", blobKey(k), nil, http.Header{"Range": {"bytes=" + interval}}, nil, n)
	if err != nil {
		return nil, 0, err
	}
	total, err := rangeTotal(r.header, interval, off+n)
	if err != nil || int64(len(r.body)) != n {
		return nil, 0, ErrCorrupt
	}
	return r.body, total, nil
}

func (b *S3Backend) PutImmutable(ctx context.Context, k Digest, data []byte) error {
	if len(data) == 0 || len(data) > maxObject || !equalHash(data, k) {
		return ErrCorrupt
	}
	_, err := b.request(ctx, "PUT", blobKey(k), nil, http.Header{"If-None-Match": {"*"}}, data, 0)
	if !errors.Is(err, ErrConflict) {
		return err
	}
	existing, err := loadObject(ctx, b, k, maxObject)
	if err != nil || !bytes.Equal(existing, data) {
		return ErrConflict
	}
	return nil
}

// Serial changes on both transitions through GC so a pre-sweep ETag
// cannot publish an object removed during the sweep.
type s3Head struct {
	Manifest
	Serial   uint64
	Sweeping uint8
}

type s3HeadV1 struct {
	Manifest manifestV1
	Serial   uint64
	Sweeping uint8
}

type s3HeadV2 struct {
	Manifest manifestV2
	Serial   uint64
	Sweeping uint8
}

func (h s3Head) record() []byte {
	if h.ReplicaID != (Digest{}) {
		return checkedRecord(h)
	}
	if h.Recovery.Count == 0 {
		return checkedRecord(s3HeadV1{h.Manifest.base(), h.Serial, h.Sweeping})
	}
	return checkedRecord(s3HeadV2{manifestV2{h.Manifest.base(), h.Recovery}, h.Serial, h.Sweeping})
}

func decodeS3Head(data []byte, h *s3Head) error {
	var legacy s3HeadV1
	var log s3HeadV2
	if len(data) == binary.Size(legacy)+sha256.Size {
		if err := decodeRecord(data, &legacy); err != nil {
			return err
		}
		*h = s3Head{legacy.Manifest.current(), legacy.Serial, legacy.Sweeping}
	} else if len(data) == binary.Size(log)+sha256.Size {
		if decodeRecord(data, &log) != nil || log.Manifest.Recovery.Count == 0 {
			return ErrCorrupt
		}
		*h = s3Head{log.Manifest.current(), log.Serial, log.Sweeping}
	} else if decodeRecord(data, h) != nil || h.ReplicaID == (Digest{}) {
		return ErrCorrupt
	}
	if !h.Recovery.Valid(h.WriterEpoch) {
		return ErrCorrupt
	}
	return nil
}

func validETag(etag string) bool {
	return !(len(etag) < 3 || etag[0] != '"' || etag[len(etag)-1] != '"' || strings.ContainsAny(etag[1:len(etag)-1], "\",\r\n"))
}

func (b *S3Backend) head(ctx context.Context) (s3Head, string, error) {
	h, tag, err := b.readHead(ctx)
	if err == nil && h.Sweeping != 0 {
		return h, "", errors.Join(ErrConflict, ErrSweepPending)
	}
	return h, tag, err
}

// Only reconciliation may act on a locked head.
func (b *S3Backend) readHead(ctx context.Context) (s3Head, string, error) {
	var h s3Head
	r, err := b.request(ctx, "GET", "head", nil, nil, nil, maxHeadBytes)
	if err != nil {
		return h, "", err
	}
	etag := r.header.Get("ETag")
	if !validETag(etag) ||
		decodeS3Head(r.body, &h) != nil || h.WriterEpoch == 0 || h.Size == 0 || h.Size%PageSize != 0 || h.Serial == 0 {
		return h, "", ErrCorrupt
	}
	if h.Sweeping > 1 {
		return h, "", ErrCorrupt
	}
	return h, etag, nil
}

func (b *S3Backend) setHead(ctx context.Context, h s3Head, etag string) (string, error) {
	headers := http.Header{"If-Match": {etag}}
	if etag == "" {
		headers = http.Header{"If-None-Match": {"*"}}
	}
	if h.Serial == ^uint64(0) {
		return "", ErrFull
	}
	h.Serial++
	r, err := b.request(ctx, "PUT", "head", nil, headers, h.record(), 0)
	return r.header.Get("ETag"), err
}

// Keep external authority diagnostics out of errors returned by this backend.
func manifestError(err error) error {
	if err == nil {
		return nil
	}
	for _, safe := range []error{ErrConflict, ErrCorrupt, ErrRange, ErrFenced, os.ErrNotExist, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	return errS3
}

func (b *S3Backend) Current(ctx context.Context, id string) (Manifest, error) {
	if m := b.cfg.ManifestStore; m != nil {
		head, err := m.Current(ctx, id)
		return head, manifestError(err)
	}
	h, _, err := b.head(ctx)
	if err != nil {
		return Manifest{}, err
	}
	if h.ID != volumeKey(id) {
		return Manifest{}, ErrConflict
	}
	return h.Manifest, nil
}

func (b *S3Backend) Claim(ctx context.Context, id string, size, epoch uint64, create bool) (Manifest, error) {
	return b.claim(ctx, id, size, epoch, create, Digest{})
}

func (b *S3Backend) ClaimReplica(ctx context.Context, id string, size, epoch uint64, create bool, peer Digest) (Manifest, error) {
	if peer == (Digest{}) {
		return Manifest{}, ErrRange
	}
	return b.claim(ctx, id, size, epoch, create, peer)
}

func (b *S3Backend) claim(ctx context.Context, id string, size, epoch uint64, create bool, peer Digest) (Manifest, error) {
	if id == "" || size == 0 || size%PageSize != 0 || epoch == 0 {
		return Manifest{}, ErrRange
	}
	if m := b.cfg.ManifestStore; m != nil {
		if err := checkGuard(ctx); err != nil {
			return Manifest{}, err
		}
		head, err := claimVolume(ctx, m, id, size, epoch, create, peer)
		return head, manifestError(err)
	}
	h := s3Head{Manifest: Manifest{ID: volumeKey(id), Size: size, WriterEpoch: epoch, ReplicaID: peer}}
	var etag string
	if !create {
		old, tag, err := b.head(ctx)
		if err != nil {
			return Manifest{}, err
		}
		if old.ID != h.ID || old.Size != size || epoch <= old.WriterEpoch || old.ReplicaID != peer {
			return Manifest{}, ErrConflict
		}
		h.Root, h.Recovery, h.Serial, etag = old.Root, old.Recovery, old.Serial, tag
	}
	if _, err := b.setHead(ctx, h, etag); err != nil {
		return Manifest{}, err
	}
	return h.Manifest, nil
}

func (b *S3Backend) CompareAndSwapManifest(ctx context.Context, id string, epoch uint64, parent, root Digest) error {
	return b.CompareAndSwapHead(ctx, id, Manifest{ID: volumeKey(id), WriterEpoch: epoch, Root: parent}, root, RecoveryHead{})
}

func (b *S3Backend) CompareAndSwapHead(ctx context.Context, id string, before Manifest, root Digest, next RecoveryHead) error {
	var h s3Head
	var tag string
	var err error
	store := b.cfg.ManifestStore
	if store != nil {
		h.Manifest, err = b.Current(ctx, id)
	} else {
		h, tag, err = b.head(ctx)
	}
	if err != nil {
		return err
	}
	if h.ID != volumeKey(id) || !matchesHead(h.Manifest, before) {
		return ErrConflict
	}
	// Recheck reachability after reading the generation used for If-Match.
	if next != (RecoveryHead{}) {
		if root != h.Root {
			return ErrConflict
		}
		err = VerifyRecoveryAppend(ctx, b, h.Manifest, next)
	} else {
		err = VerifyChild(ctx, b, h.Manifest, root)
	}
	if err != nil {
		return err
	}
	if err = checkGuard(ctx); err != nil {
		return err
	}
	if store != nil {
		if next.Count == 0 && h.Recovery.Count == 0 && h.ReplicaID == (Digest{}) {
			return manifestError(store.CompareAndSwapManifest(ctx, id, h.WriterEpoch, h.Root, root))
		}
		if authority := recoveryStore(store); authority != nil {
			return manifestError(authority.CompareAndSwapHead(ctx, id, h.Manifest, root, next))
		}
		return ErrConflict
	}
	h.Root, h.Recovery = root, next
	_, err = b.setHead(ctx, h, tag)
	return err
}

// Scoped shares the HTTPS pool while restricting requests to a child prefix.
func (b *S3Backend) Scoped(prefix string) (*S3Backend, error) {
	for _, part := range strings.Split(prefix, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\\?#%") {
			return nil, ErrRange
		}
	}
	child := *b
	child.prefix += prefix + "/"
	child.cfg.Prefix = child.prefix
	return &child, nil
}
