package sbd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type bucket struct {
	mu       sync.Mutex
	objects  map[string][]byte
	fail     []int
	fault    string
	requests int
	stale    bool
	deletes  int
}

const diagnostic = "Authorization private-key session-token access-id ?X-Amz-Signature=sensitive"

// Reconstruct the signature from the observed wire request, independently
// of the client's signer. Include conditional headers and session tokens.
func signed(r *http.Request, data []byte) bool {
	stamp := r.Header.Get("X-Amz-Date")
	if len(stamp) != 16 || r.Header.Get("X-Amz-Security-Token") != "session-token" || r.Header.Get("X-Amz-Content-Sha256") != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return false
	}
	scope := stamp[:8] + "/auto/s3/aws4_request"
	names := []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"}
	for _, k := range []string{"if-match", "if-none-match", "range"} {
		if r.Header.Get(k) != "" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	headers := ""
	for _, k := range names {
		v := r.Header.Get(k)
		if k == "host" {
			v = r.Host
		}
		headers += k + ":" + v + "\n"
	}
	list := strings.Join(names, ";")
	canonical := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%x", r.Method, r.URL.EscapedPath(), r.URL.RawQuery, headers, list, sha256.Sum256(data))
	key := []byte("AWS4private-key")
	for _, part := range append(strings.Split(scope, "/"), fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", stamp, scope, sha256.Sum256([]byte(canonical)))) {
		signer := hmac.New(sha256.New, key)
		signer.Write([]byte(part))
		key = signer.Sum(nil)
	}
	return r.Header.Get("Authorization") == fmt.Sprintf("AWS4-HMAC-SHA256 Credential=access-id/%s, SignedHeaders=%s, Signature=%x", scope, list, key)
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.requests++
	data, err := io.ReadAll(r.Body)
	if err != nil || !signed(r, data) {
		w.WriteHeader(403)
		return
	}
	if len(b.fail) > 0 {
		status := b.fail[0]
		b.fail = b.fail[1:]
		w.Header().Set("Retry-After", "999999")
		http.Error(w, diagnostic, status)
		return
	}
	if r.URL.Query().Get("list-type") == "2" {
		fmt.Fprint(w, "<ListBucketResult><IsTruncated>false</IsTruncated>")
		for path := range b.objects {
			key := strings.TrimPrefix(path, "/test/")
			if strings.HasPrefix(key, r.URL.Query().Get("prefix")) {
				fmt.Fprintf(w, "<Contents><Key>%s</Key><LastModified>2020-01-01T00:00:00Z</LastModified></Contents>", key)
			}
		}
		fmt.Fprint(w, "</ListBucketResult>")
		return
	}
	if !strings.HasPrefix(r.URL.EscapedPath(), "/test/a%20b/%2B/") {
		w.WriteHeader(400)
		return
	}
	path := r.URL.Path
	obj, exists := b.objects[path]
	etag := func(d []byte) string { return fmt.Sprintf("\"%x\"", sha256.Sum256(d)) }
	switch r.Method {
	case "PUT":
		if int64(len(data)) != r.ContentLength || r.ContentLength <= 0 {
			w.WriteHeader(400)
			return
		}
		if match := r.Header.Get("If-Match"); match != "" {
			if b.stale || !exists || match != etag(obj) || !strings.HasSuffix(path, "/head") {
				w.WriteHeader(412)
				return
			}
		} else if r.Header.Get("If-None-Match") != "*" || exists {
			w.WriteHeader(412)
			return
		}
		b.objects[path] = data
		w.Header().Set("ETag", etag(data))
		w.WriteHeader(200)
	case "DELETE":
		b.deletes++
		delete(b.objects, path)
		w.WriteHeader(204)
	default:
		if !exists {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("ETag", etag(obj))
		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", strconv.Itoa(len(obj)))
			return
		}
		if strings.HasSuffix(path, "/head") {
			w.Write(obj)
			return
		}
		var start, end int
		if _, err = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || start < 0 || end < start || end >= len(obj) {
			w.WriteHeader(416)
			return
		}
		chunk := bytes.Clone(obj[start : end+1])
		total := len(obj)
		switch b.fault {
		case "full":
			w.Write(obj)
			return
		case "start":
			start++
		case "end":
			end++
		case "size":
			total++
		case "short":
			chunk = chunk[:len(chunk)-1]
		case "long":
			chunk = append(chunk, 0)
		case "tamper":
			chunk[0] ^= 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
		w.WriteHeader(206)
		w.(http.Flusher).Flush()
		w.Write(chunk)
	}
}

func emulate(t *testing.T) (*S3Backend, *bucket) {
	t.Helper()
	svc := &bucket{objects: make(map[string][]byte)}
	server := httptest.NewTLSServer(svc)
	t.Cleanup(server.Close)
	b, err := NewS3Backend(S3Config{Endpoint: server.URL, Region: "auto", Bucket: "test", Prefix: "a b/+", PathStyle: true, RetryCap: time.Millisecond, Credentials: S3Credentials{"access-id", "private-key", "session-token"}})
	must(t, err)
	b.transport = server.Client().Transport
	t.Cleanup(b.CloseIdleConnections)
	return b, svc
}

func TestS3RangeRetry(t *testing.T) {
	b, svc := emulate(t)
	ctx := t.Context()
	data := []byte("immutable bytes")
	k := sha256.Sum256(data)
	var calls atomic.Int32
	b.cfg.Provider = func(context.Context) (S3Credentials, error) { calls.Add(1); return b.cfg.Credentials, nil }
	svc.fail = []int{429, 500, 503}
	must(t, b.PutImmutable(ctx, k, data))
	if calls.Load() != 4 || retryDelay("300", 2, time.Millisecond) != time.Millisecond {
		t.Fatal("retry limit")
	}
	must(t, b.PutImmutable(ctx, k, data))
	got, err := b.GetRange(ctx, k, 3, 4)
	must(t, err)
	if !bytes.Equal(got, data[3:7]) {
		t.Fatal("range offset")
	}
	for _, fault := range []string{"full", "start", "end", "size", "short", "long"} {
		svc.mu.Lock()
		svc.fault = fault
		svc.mu.Unlock()
		if _, err = b.GetRange(ctx, k, 3, 4); !errors.Is(err, ErrCorrupt) {
			t.Fatal(fault, err)
		}
	}
	svc.mu.Lock()
	svc.fault = "tamper"
	svc.mu.Unlock()
	if err = b.PutImmutable(ctx, k, data); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.fail = []int{503, 503, 503, 503, 503}
	svc.mu.Unlock()
	before := calls.Load()
	_, err = b.Head(ctx, k)
	if !errors.Is(err, errS3) || calls.Load()-before != 4 {
		t.Fatal("unbounded retries", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestS3RedactionAndCancellation(t *testing.T) {
	cfg := S3Config{Endpoint: "https://objects.example", Region: "auto", Bucket: "test", Credentials: S3Credentials{"access-id", "private-key", "session-token"}}
	b, err := NewS3Backend(cfg)
	must(t, err)
	check := func(e error) {
		t.Helper()
		if e == nil {
			t.Fatal("accepted bad response")
		}
		for ; e != nil; e = errors.Unwrap(e) {
			for _, text := range strings.Fields(diagnostic) {
				if strings.Contains(e.Error(), text) {
					t.Fatal("sensitive diagnostic escaped")
				}
			}
		}
	}
	cfg.Endpoint = "https://objects.example/?X-Amz-Signature=sensitive"
	_, err = NewS3Backend(cfg)
	check(err)
	b.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "test.objects.example" || !strings.HasPrefix(r.URL.Path, "/objects/") {
			t.Fatal("virtual host")
		}
		return nil, errors.New(diagnostic)
	})
	_, err = b.Head(t.Context(), Digest{})
	check(err)
	b.cfg.Provider = func(context.Context) (S3Credentials, error) { return S3Credentials{}, errors.New(diagnostic) }
	_, err = b.Head(t.Context(), Digest{})
	check(err)
	b.cfg.Provider = nil
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.transport = roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(diagnostic)), Header: http.Header{"Retry-After": {"600"}}}, nil
	})
	_, err = b.Head(ctx, Digest{})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestS3CASQuarantine(t *testing.T) {
	ctx := t.Context()
	b, svc := emulate(t)
	o := options(t, b, 1)
	v := mount(t, o)
	if _, err := b.Claim(ctx, o.VolumeID, o.Size, 1, true); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	must(t, v.Write(ctx, 0, []byte("live"), true))
	root := seal(t, v)
	if err := b.CompareAndSwapManifest(ctx, o.VolumeID, 1, Digest{}, root); !errors.Is(err, ErrConflict) {
		t.Fatal("stale parent", err)
	}
	svc.mu.Lock()
	svc.stale = true
	svc.mu.Unlock()
	if _, err := b.Claim(ctx, o.VolumeID, o.Size, 2, false); !errors.Is(err, ErrConflict) {
		t.Fatal("stale If-Match", err)
	}
	svc.mu.Lock()
	svc.stale = false
	svc.mu.Unlock()
	next := mount(t, options(t, b, 2))
	if err := b.CompareAndSwapManifest(ctx, o.VolumeID, 1, root, root); !errors.Is(err, ErrConflict) {
		t.Fatal("stale epoch", err)
	}
	svc.mu.Lock()
	svc.fault = "tamper"
	svc.mu.Unlock()
	if err := next.Read(ctx, 0, make([]byte, 4)); err == nil || !next.Quarantined() {
		t.Fatal("tamper accepted", err)
	}
}

func TestS3Sweep(t *testing.T) {
	b, svc := emulate(t)
	ctx := t.Context()
	v := mount(t, options(t, b, 1))
	must(t, v.Write(ctx, 0, []byte("retained"), false))
	root := seal(t, v)
	must(t, v.Write(ctx, 0, []byte("active"), false))
	seal(t, v)
	_, err := putMissing(ctx, b, []byte("orphan"))
	must(t, err)
	now := time.Now()
	plan, err := planGC(ctx, b, GCPolicy{Grace: time.Hour, Retain: []Digest{root}}, func() time.Time { return now })
	must(t, err)
	if len(plan.Candidates()) != 1 {
		t.Fatal("unexpected candidates")
	}
	now = now.Add(2 * time.Hour)
	n, err := plan.Sweep(ctx, 1)
	must(t, err)
	svc.mu.Lock()
	deletes := svc.deletes
	svc.mu.Unlock()
	if n != 1 || deletes != 1 {
		t.Fatal("sweep")
	}
	checkData(t, mount(t, options(t, b, 2)), []byte("active"))
}

type externalHead struct{ m Manifest }

func (e *externalHead) Current(context.Context, string) (Manifest, error) { return e.m, nil }
func (e *externalHead) Claim(_ context.Context, id string, size, epoch uint64, create bool) (Manifest, error) {
	if !create || e.m.WriterEpoch != 0 {
		return Manifest{}, ErrConflict
	}
	e.m = Manifest{ID: volumeKey(id), Size: size, WriterEpoch: epoch}
	return e.m, nil
}
func (e *externalHead) CompareAndSwapManifest(_ context.Context, id string, epoch uint64, parent, root Digest) error {
	if e.m.ID != volumeKey(id) || e.m.WriterEpoch != epoch || e.m.Root != parent {
		return ErrConflict
	}
	e.m.Root = root
	return nil
}

func TestS3ExternalManifest(t *testing.T) {
	b, svc := emulate(t)
	store := new(externalHead)
	b.cfg.ManifestStore = store
	v := mount(t, options(t, b, 1))
	must(t, v.Write(t.Context(), 0, []byte("external"), false))
	if seal(t, v) != store.m.Root {
		t.Fatal("head was not delegated")
	}
	if _, err := PlanGC(t.Context(), b, GCPolicy{Grace: time.Hour}); !errors.Is(err, ErrConflict) {
		t.Fatal("unsafe native collector")
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	for name := range svc.objects {
		if strings.HasSuffix(name, "/head") {
			t.Fatal("unexpected native manifest")
		}
	}
}

func TestS3GCUncertainDelete(t *testing.T) {
	ctx := t.Context()
	b, svc := emulate(t)
	v := mount(t, options(t, b, 1))
	_, err := putMissing(ctx, b, []byte("orphan"))
	must(t, err)
	now := time.Now()
	plan, err := planGC(ctx, b, GCPolicy{Grace: time.Hour}, func() time.Time { return now })
	must(t, err)
	now = now.Add(2 * time.Hour)
	wire := b.transport
	var attempts atomic.Int32
	b.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, e := wire.RoundTrip(r)
		if r.Method == "DELETE" && e == nil {
			attempts.Add(1)
			resp.Body.Close()
			return nil, errors.New(diagnostic)
		}
		return resp, e
	})
	defer func() { b.transport = wire }()
	if _, err = plan.Sweep(ctx, 1); !errors.Is(err, errSweepPending) || attempts.Load() != 1 {
		t.Fatal("uncertain delete", err)
	}
	if _, err = b.Current(ctx, v.opts.VolumeID); !errors.Is(err, ErrConflict) {
		t.Fatal("unlocked after ambiguous DELETE")
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.deletes != 1 {
		t.Fatal("repeated delete")
	}
}
