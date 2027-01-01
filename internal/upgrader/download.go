package upgrader

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/dlprogress"
	"github.com/SingularityX-Evolution/hybridbox/internal/hosthttp"
)

const DefaultRate = 2 << 20
const maxRetryAfter = time.Minute

var errTransfer = errors.New("upgrade transfer failed")
var errIntegrity = errors.New("upgrade size or SHA-256 mismatch")

// The mirror is part of the offline installation policy, never metadata.
// No cookies, redirects, control client certificates, or control CA.
func validOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.String() == "https://"+u.Host && !strings.ContainsAny(raw, "?#")
}
func publicClient() *http.Client {
	tr := hosthttp.ControlTransport(&tls.Config{MinVersion: tls.VersionTLS12})
	tr.MaxConnsPerHost = 1
	tr.DisableCompression = true
	tr.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func strong(tag string) bool {
	if len(tag) < 2 || len(tag) > 512 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for _, c := range tag[1 : len(tag)-1] {
		if c < 33 || c > 126 || c == '"' {
			return false
		}
	}
	return true
}

type progress struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	Offset int64  `json:"offset"`
	ETag   string `json:"etag"`
}

type DownloadOptions struct {
	Rate          int64
	Progress      io.Writer
	ProgressLabel string
}

type transfer struct {
	out    io.Writer
	label  string
	store  *StateStore
	f      *os.File
	client *http.Client
	sleep  func(context.Context, time.Duration) error
	rate   int64
	now    func() time.Time
	last   time.Time
	tokens float64
	progress
}

func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func (t *transfer) throttle(ctx context.Context, n int) error {
	if t.rate == 0 {
		return nil
	}
	now := t.now()
	t.tokens = min(float64(t.rate), t.tokens+now.Sub(t.last).Seconds()*float64(t.rate)) - float64(n)
	t.last = now
	if t.tokens >= 0 {
		return nil
	}
	return t.sleep(ctx, time.Duration(-t.tokens*float64(time.Second)/float64(t.rate)))
}
func (t *transfer) checkpoint() error {
	if e := t.f.Sync(); e != nil {
		return e
	}
	b, e := json.Marshal(t.progress)
	if e != nil {
		return e
	}
	return t.store.atomic("progress.json", b)
}
func (t *transfer) reset() error {
	t.Offset = 0
	t.ETag = ""
	if e := t.f.Truncate(0); e != nil {
		return e
	}
	if _, e := t.f.Seek(0, 0); e != nil {
		return e
	}
	return t.checkpoint()
}

func (t *transfer) resume() error {
	b, e := t.store.read("progress.json")
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	var p progress
	st, e := t.f.Stat()
	if e != nil {
		return e
	}
	if strict(b, &p) != nil || p.Size != t.Size || p.Digest != t.Digest || !strong(p.ETag) || p.Offset <= 0 || p.Offset > p.Size || p.Offset > st.Size() {
		return t.reset()
	}
	t.progress = p
	if e = t.f.Truncate(p.Offset); e != nil {
		return e
	}
	_, e = t.f.Seek(p.Offset, 0)
	return e
}

func retryAfter(h string, now time.Time) time.Duration {
	if n, e := strconv.ParseUint(h, 10, 63); errors.Is(e, strconv.ErrRange) {
		return 1<<63 - 1
	} else if e == nil {
		if n > uint64((1<<63-1)/time.Second) {
			return 1<<63 - 1
		}
		return time.Duration(n) * time.Second
	}
	if at, e := http.ParseTime(h); e == nil {
		return max(0, at.Sub(now))
	}
	return 0
}

func (t *transfer) run(ctx context.Context, origin string, a Asset) error {
	if !validOrigin(origin) || a.Size <= 0 || a.Size > maxImage || !isDigest(a.Digest) || t.rate < 0 {
		return errMetadata
	}
	t.Digest, t.Size = a.Digest, a.Size
	f, e := t.store.file("download.part", os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if errors.Is(e, os.ErrExist) {
		f, e = t.store.file("download.part", os.O_RDWR)
	}
	if e != nil {
		return e
	}
	defer f.Close()
	t.f = f
	if e = t.resume(); e != nil {
		return e
	}
	for attempt := 0; t.Offset < t.Size; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		retry, delay, err := t.attempt(ctx, origin+"/sha256/"+a.Digest)
		if err == nil {
			break
		}
		if !retry || attempt == 5 {
			return err
		}
		if e = t.sleep(ctx, max(time.Second<<attempt, delay)); e != nil {
			return e
		}
		if !strong(t.ETag) {
			if e = t.reset(); e != nil {
				return e
			}
		}
	}
	if e = t.checkpoint(); e != nil {
		return e
	}
	if st, err := f.Stat(); err != nil || st.Size() != a.Size || t.store.check("download.part", a.Digest) != nil {
		if e = t.reset(); e != nil {
			return e
		}
		return errIntegrity
	}
	return ctx.Err()
}

// Follow the onboarding downloader's bounded identity and Range rules, but
// persist only fsynced bytes associated with a single strong validator.
func (t *transfer) attempt(parent context.Context, raw string) (bool, time.Duration, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if e != nil {
		return false, 0, errTransfer
	}
	req.Header.Set("Accept-Encoding", "identity")
	if t.Offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", t.Offset))
		req.Header.Set("If-Range", t.ETag)
	}
	resp, e := t.client.Do(req)
	if e != nil {
		return true, 0, errTransfer
	}
	defer resp.Body.Close()
	header := resp.Header
	tag := header.Get("ETag")
	if len(header.Values("ETag")) > 1 || len(header.Values("Content-Encoding")) > 1 || (header.Get("Content-Encoding") != "" && header.Get("Content-Encoding") != "identity") {
		return false, 0, errTransfer
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if len(header.Values("Content-Range")) != 0 {
			return false, 0, errTransfer
		}
		if t.Offset != 0 {
			if e = t.reset(); e != nil {
				return false, 0, e
			}
		}
		if strong(tag) {
			t.ETag = tag
		}
	case http.StatusPartialContent:
		want := fmt.Sprintf("bytes %d-%d/%d", t.Offset, t.Size-1, t.Size)
		if t.Offset == 0 || len(header.Values("Content-Range")) != 1 || header.Get("Content-Range") != want {
			return false, 0, errTransfer
		}
		if !strong(tag) || tag != t.ETag {
			if e = t.reset(); e != nil {
				return false, 0, e
			}
			return true, 0, errTransfer
		}
	case http.StatusRequestedRangeNotSatisfiable:
		if e = t.reset(); e != nil {
			return false, 0, e
		}
		return true, 0, errTransfer
	case http.StatusTooManyRequests:
		delay := retryAfter(header.Get("Retry-After"), t.now())
		if delay > maxRetryAfter {
			return false, 0, errTransfer
		}
		return true, delay, errTransfer
	default:
		return resp.StatusCode >= 500 || resp.StatusCode == 408, 0, errTransfer
	}
	if resp.ContentLength >= 0 && resp.ContentLength != t.Size-t.Offset {
		return false, 0, errTransfer
	}
	last := t.Offset
	// At low configured rates a full 32 KiB chunk could spend minutes
	// waiting for tokens before the next progress update.
	chunk := int64(32 * 1024)
	if t.rate > 0 {
		chunk = min(chunk, max(1, t.rate/5))
	}
	buf := make([]byte, chunk)
	meter := dlprogress.New(t.out, dlprogress.Options{Label: t.label, InitialOffset: t.Offset, TotalBytes: t.Size})
	defer meter.Abort()
	body := dlprogress.NewIdleTimeoutReader(resp.Body, cancel, 0)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			if int64(n) > t.Size-t.Offset {
				return false, 0, errIntegrity
			}
			if e = t.throttle(ctx, n); e != nil {
				return false, 0, e
			}
			if _, e = t.f.Write(buf[:n]); e != nil {
				return false, 0, e
			}
			t.Offset += int64(n)
			if t.Offset-last >= 1<<20 {
				if e = t.checkpoint(); e != nil {
					return false, 0, e
				}
				last = t.Offset
			}
			meter.Add(n)
		}
		if readErr != nil {
			if e = t.checkpoint(); e != nil {
				return false, 0, e
			}
			if readErr == io.EOF && t.Offset == t.Size {
				meter.Finish()
				return false, 0, nil
			}
			if ctx.Err() != nil && parent.Err() == nil {
				return true, 0, readErr
			}
			return true, 0, errTransfer
		}
	}
}

func (s *StateStore) download(ctx context.Context, origin string, a Asset, opts DownloadOptions) error {
	c := publicClient()
	defer c.CloseIdleConnections()
	t := transfer{store: s, client: c, rate: opts.Rate, out: opts.Progress, label: opts.ProgressLabel, now: time.Now, sleep: wait}
	return t.run(ctx, origin, a)
}
