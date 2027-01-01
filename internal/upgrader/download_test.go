package upgrader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/testutil"
)

var sample = Asset{"daemon-darwin-arm64", "raw", 6, sum([]byte("abcdef"))}

func TestProxyResumeAndBackoff(t *testing.T) {
	s := privateStore(t)
	var attempts atomic.Int32
	dst := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept-Encoding") != "identity" || len(r.TLS.PeerCertificates) != 0 {
			t.Error("unexpected credentials/encoding")
		}
		if r.URL.Path != "/sha256/"+sample.Digest {
			t.Error("wrong path")
		}
		w.Header().Set("ETag", `"v1"`)
		switch attempts.Add(1) {
		case 1:
			w.Header().Set("Content-Length", "6")
			io.WriteString(w, "abc")
		case 2:
			w.Header().Set("Retry-After", "17")
			w.WriteHeader(429)
		case 3:
			if r.Header.Get("Range") != "bytes=3-" || r.Header.Get("If-Range") != `"v1"` {
				t.Error("missing range validator")
			}
			w.Header().Set("Content-Range", "bytes 3-5/6")
			w.WriteHeader(206)
			io.WriteString(w, "def")
		default:
			t.Error("unexpected retry")
		}
	}))
	defer dst.Close()
	connects := testutil.ConnectProxy(t, "example.com:443", dst.Listener.Addr().String())
	newTransfer := func() *transfer {
		c := publicClient()
		tr := c.Transport.(*http.Transport)
		if tr.TLSClientConfig.RootCAs != nil || len(tr.TLSClientConfig.Certificates) != 0 || c.Jar != nil || tr.MaxConnsPerHost != 1 {
			t.Fatal("shared client configuration")
		}
		tr.TLSClientConfig.RootCAs = dst.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		return &transfer{store: s, client: c, now: time.Now}
	}
	first := newTransfer()
	first.sleep = func(context.Context, time.Duration) error { return context.Canceled }
	if e := first.run(t.Context(), "https://example.com", sample); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	first.client.CloseIdleConnections()
	t.Setenv("HBX_PROGRESS", "tty")
	second := newTransfer()
	var log strings.Builder
	second.out = &log
	second.label = "Downloading daemon"
	defer second.client.CloseIdleConnections()
	var backoff time.Duration
	second.sleep = func(_ context.Context, d time.Duration) error { backoff = d; return nil }
	must(t, second.run(t.Context(), "https://example.com", sample))
	if got := log.String(); !strings.Contains(got, "\rDownloading daemon [##########----------] 50.0%") || !strings.Contains(got, "100.0%") || !strings.HasSuffix(got, "ETA 00:00\n") {
		t.Fatalf("%q", got)
	}
	if connects.Load() < 2 || backoff != 17*time.Second || attempts.Load() != 3 {
		t.Fatalf("CONNECT count %d, retry %v", connects.Load(), backoff)
	}
	must(t, s.check("download.part", sample.Digest))
	if retryAfter(epoch.Add(time.Minute).Format(http.TimeFormat), epoch) != time.Minute {
		t.Fatal("HTTP date ignored")
	}
}

func TestChangedETagInvalidRangeAndDigest(t *testing.T) {
	for _, mode := range []string{"changed", "ignored", "weak", "bad-range", "tampered", "refused", "416", "duplicate-range"} {
		t.Run(mode, func(t *testing.T) {
			s := privateStore(t)
			must(t, s.atomic("download.part", []byte("abc")))
			p := progress{sample.Digest, 6, 3, `"original"`}
			if mode == "weak" {
				p.ETag = `W/"weak"`
			}
			must(t, s.atomic("progress.json", encode(t, p)))
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				if n > 1 || mode == "weak" {
					if r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "" {
						t.Error("did not restart from zero")
					}
					io.WriteString(w, "abcdef")
					return
				}
				if r.Header.Get("If-Range") != p.ETag {
					t.Error("missing validator")
				}
				switch mode {
				case "refused":
					http.Error(w, "private-test-value", 403)
					return
				case "416":
					w.WriteHeader(416)
					return
				case "ignored":
					io.WriteString(w, "abcdef")
					return
				}
				w.Header().Set("ETag", p.ETag)
				w.Header().Set("Content-Range", "bytes 3-5/6")
				switch mode {
				case "changed":
					w.Header().Set("ETag", `"new"`)
				case "bad-range":
					w.Header().Set("Content-Range", "bytes 2-5/6")
				case "duplicate-range":
					w.Header().Add("Content-Range", "bytes 3-5/6")
				}
				w.WriteHeader(206)
				if mode == "tampered" {
					io.WriteString(w, "xyz")
				} else {
					io.WriteString(w, "def")
				}
			}))
			defer srv.Close()
			x := transfer{store: s, client: srv.Client(), sleep: func(context.Context, time.Duration) error { return nil }, now: time.Now}
			e := x.run(t.Context(), srv.URL, sample)
			switch mode {
			case "refused", "bad-range", "duplicate-range", "tampered":
				if e == nil || requests.Load() != 1 || strings.Contains(fmt.Sprint(e), "private-test-value") {
					t.Fatalf("untrusted response: %v", e)
				}
			default:
				must(t, e)
				must(t, s.check("download.part", sample.Digest))
			}
		})
	}
}

func TestNoSymlinkHardlinkOrTraversal(t *testing.T) {
	s := privateStore(t)
	victim := filepath.Join(t.TempDir(), "outside")
	must(t, os.WriteFile(victim, []byte("leave alone"), 0600))
	if _, e := s.file("../outside", os.O_RDWR); e == nil {
		t.Fatal("traversal")
	}
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		path := filepath.Join(s.dir, "download.part")
		must(t, link(victim, path))
		x := transfer{store: s, client: publicClient(), now: time.Now}
		if e := x.run(t.Context(), "https://example.com", sample); e == nil {
			t.Fatal("unsafe link accepted")
		}
		must(t, os.Remove(path))
	}
	got, e := os.ReadFile(victim)
	must(t, e)
	if string(got) != "leave alone" {
		t.Fatal("modified external file")
	}
	link := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(s.dir, link))
	if unsafe, e := Open(link); e == nil {
		unsafe.Close()
		t.Fatal("followed parent symlink")
	}
}
func TestRateLimitAndRedaction(t *testing.T) {
	now := epoch
	x := transfer{rate: DefaultRate, now: func() time.Time { return now }, sleep: func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }}
	must(t, x.throttle(t.Context(), DefaultRate))
	must(t, x.throttle(t.Context(), DefaultRate/2))
	if now.Sub(epoch) != 500*time.Millisecond {
		t.Fatal("incorrect rate")
	}
	x.store = privateStore(t)
	testutil.ProxyEnv(t, "https://fixture:private-test-value@invalid:0")
	t.Setenv("NO_PROXY", "localhost")
	x.client = publicClient()
	e := x.run(t.Context(), "https://example.com", sample)
	if e == nil || strings.Contains(e.Error(), "private-test-value") {
		t.Fatal("unsafe error")
	}
	for _, url := range []string{"http://example.com", "https://user@example.com", "https://example.com/path", "https://example.com?token=value"} {
		if validOrigin(url) {
			t.Fatal("unsafe origin")
		}
	}
}

func TestRetryAfterBoundsAndLockRelease(t *testing.T) {
	for _, value := range []string{"999999999", "9999999999999999999999", epoch.Add(24 * time.Hour).Format(http.TimeFormat), "60"} {
		t.Run(value, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.Header().Set("Retry-After", value)
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				io.WriteString(w, "abcdef")
			}))
			defer server.Close()
			s := privateStore(t)
			var delays []time.Duration
			x := transfer{store: s, client: server.Client(), now: func() time.Time { return epoch }, sleep: func(_ context.Context, d time.Duration) error {
				delays = append(delays, d)
				return nil
			}}
			err := func() error {
				lock, e := s.Lock()
				must(t, e)
				defer lock.Close()
				return x.run(t.Context(), server.URL, sample)
			}()
			if value == "60" {
				if err != nil || len(delays) != 1 || delays[0] != time.Minute || requests.Load() != 2 {
					t.Fatalf("valid retry: %v %v", err, delays)
				}
			} else if !errors.Is(err, errTransfer) || len(delays) != 0 || requests.Load() != 1 {
				t.Fatalf("unbounded backoff: %v %v", err, delays)
			}
			lock, e := s.Lock()
			must(t, e)
			must(t, lock.Close())
		})
	}
}

func TestProgressIncludesRateLimit(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "tty")
	data := strings.Repeat("x", 128*1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, data) }))
	defer srv.Close()
	var out strings.Builder
	x := transfer{store: privateStore(t), client: srv.Client(), now: time.Now, sleep: wait, rate: 64 * 1024, out: &out, label: "Downloading hbx"}
	asset := Asset{sample.Name, "raw", int64(len(data)), sum([]byte(data))}
	must(t, x.run(t.Context(), srv.URL, asset))
	log := out.String()
	if !strings.Contains(log, "KiB/s") || !strings.Contains(log, "ETA 00:01") || !strings.Contains(log, "100.0%") {
		t.Fatal(log)
	}
}
