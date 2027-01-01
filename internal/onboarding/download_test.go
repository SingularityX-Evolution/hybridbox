package onboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func testArtifact(url string, data []byte) Artifact {
	return Artifact{Name: "image", URL: url, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Format: "file"}
}

func TestDownloadResumesAfterTwoDisconnects(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "line")
	data := bytes.Repeat([]byte("abcdefgh"), 1<<19)
	var calls, sent atomic.Int64
	offsets := []int{0, len(data) / 2, 3 * len(data) / 4, len(data)}
	dir := privateTempDir(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= 3 {
			t.Error("extra request")
			w.WriteHeader(400)
			return
		}
		start, end := offsets[i], offsets[i+1]
		want := ""
		w.Header().Set("Content-Length", fmt.Sprint(len(data)-start))
		if start > 0 {
			want = fmt.Sprintf("bytes=%d-", start)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(data)-1, len(data)))
			w.WriteHeader(206)
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 || !strings.HasSuffix(files[0].Name(), ".part") {
				t.Error("expected one private part")
				return
			}
			st, err := files[0].Info()
			if err != nil || st.Mode().Perm() != 0600 || st.Size() != int64(start) {
				t.Errorf("part: %v, %v", st, err)
			}
		}
		if got := r.Header.Get("Range"); got != want {
			t.Errorf("Range %q, want %q", got, want)
		}
		n, err := w.Write(data[start:end])
		if err != nil {
			t.Error(err)
		}
		sent.Add(int64(n))
		if i < 2 {
			w.(http.Flusher).Flush()
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}
	}))
	defer srv.Close()
	dest := filepath.Join(dir, "image")
	a := testArtifact(srv.URL, data)
	var out bytes.Buffer
	opts := downloadOptions{idle: 3 * time.Second, backoff: time.Millisecond, out: &out}
	if err := opts.download(t.Context(), srv.Client(), a, dest, 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, data) || !matchesFile(dest, a) || calls.Load() != 3 || sent.Load() != a.Size {
		t.Fatalf("got %d bytes, %d sent in %d attempts: %v", len(got), sent.Load(), calls.Load(), err)
	}
	log := out.String()
	if strings.Count(log, "断点续传 image...") != 2 || !strings.Contains(log, "从 2.0 MiB") || !strings.Contains(log, "从 3.0 MiB") || !strings.Contains(log, "预计剩余 00:00") || strings.Count(log, "100.0%") != 1 || !strings.Contains(log, "MiB/s") || strings.Contains(log, "\r") || strings.Count(log, "\n") > 15 {
		t.Fatalf("progress: %q", log)
	}
}

func TestDownloadRecoversOrRejectsResumedResponse(t *testing.T) {
	data := []byte("abcdefgh")
	for _, tc := range []struct {
		mode    string
		calls   int64
		failure string
	}{
		{"ignore", 2, ""}, {"416", 3, ""}, {"corrupt", 3, ""}, {"always-corrupt", 3, "SHA256"},
		{"bad-start", 2, "Content-Range"}, {"bad-end", 2, "Content-Range"}, {"bad-total", 2, "Content-Range"}, {"bad-format", 2, "Content-Range"},
		{"overrun", 2, "exceeded"}, {"stalled", 2, ""}, {"server-error", 3, ""}, {"short-range", 3, ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := calls.Add(1)
				want := ""
				if i == 2 || i == 3 && tc.mode == "server-error" {
					want = "bytes=4-"
				}
				if i == 3 && tc.mode == "short-range" {
					want = "bytes=6-"
				}
				if got := r.Header.Get("Range"); got != want {
					t.Errorf("request %d: Range %q want %q", i, got, want)
				}
				switch i {
				case 1:
					w.Header().Set("Content-Length", "8")
					w.Write(data[:4])
					w.(http.Flusher).Flush()
					if tc.mode == "stalled" {
						<-r.Context().Done()
					}
				case 2:
					header := "bytes 4-7/8"
					payload := data[4:]
					switch tc.mode {
					case "ignore":
						w.Write(data)
						return
					case "416":
						w.WriteHeader(416)
						return
					case "server-error":
						w.WriteHeader(503)
						return
					case "bad-start":
						header = "bytes 2-7/8"
					case "bad-end":
						header = "bytes 4-8/8"
					case "bad-total":
						header = "bytes 4-7/9"
					case "bad-format":
						header = "bytes 4-7/8 junk"
					case "corrupt", "always-corrupt":
						payload = []byte("bad!")
					case "overrun":
						payload = []byte("efghi")
					case "short-range":
						header = "bytes 4-5/8"
						payload = data[4:6]
					}
					w.Header().Set("Content-Range", header)
					w.WriteHeader(206)
					w.(http.Flusher).Flush()
					w.Write(payload)
				case 3:
					switch tc.mode {
					case "always-corrupt":
						w.Write([]byte("badbytes"))
					case "short-range", "server-error":
						http.ServeContent(w, r, "image", time.Time{}, bytes.NewReader(data))
					default:
						w.Write(data)
					}
				default:
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			dir := privateTempDir(t)
			dest := filepath.Join(dir, "image")
			a := testArtifact(srv.URL, data)
			opts := downloadOptions{idle: 200 * time.Millisecond, backoff: time.Millisecond}
			err := opts.download(t.Context(), srv.Client(), a, dest, 0)
			files, _ := os.ReadDir(dir)
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) || len(files) != 0 {
					t.Fatalf("expected %s without files: %v %v", tc.failure, err, files)
				}
			} else if err != nil || len(files) != 1 || !matchesFile(dest, a) {
				t.Fatalf("incorrect download: %v %v", err, files)
			}
			if calls.Load() != tc.calls {
				t.Fatalf("%d requests, expected %d", calls.Load(), tc.calls)
			}
		})
	}
}

func TestDownloadRetryLimitAndCancellation(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	dir := privateTempDir(t)
	a := testArtifact(srv.URL, []byte("test"))
	dest := filepath.Join(dir, "image")
	opts := downloadOptions{idle: time.Second, backoff: time.Millisecond}
	if err := opts.download(t.Context(), srv.Client(), a, dest, 0); err == nil || calls.Load() != 7 {
		t.Fatalf("retries: %v %d", err, calls.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	opts.backoff = time.Minute
	if err := opts.download(ctx, srv.Client(), a, dest, 0); !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 8 {
		t.Fatalf("cancel: %v %d", err, calls.Load())
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("leftovers: %v %v", entries, err)
	}
}

func TestPublicDownloadTransportTimeouts(t *testing.T) {
	c := PublicClient()
	tr := c.Transport.(*http.Transport)
	if c.Timeout != 0 || tr.DialContext == nil || tr.ResponseHeaderTimeout != 30*time.Second || tr.TLSHandshakeTimeout != 15*time.Second || tr.IdleConnTimeout != 90*time.Second {
		t.Fatal("expected bounded setup and no absolute body deadline")
	}
}

// A stream reset can arrive after the last data frame but before EOF.
// A subsequent 416 must still verify the complete staged file.
func TestDownloadHTTP2ResetAndCompletedRange(t *testing.T) {
	data := bytes.Repeat([]byte("01234567"), 32768)
	for _, offset := range []int{len(data) / 2, len(data)} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("expected HTTP/2, got %s", r.Proto)
				}
				switch calls.Add(1) {
				case 1:
					w.WriteHeader(http.StatusOK)
					w.Write(data[:offset])
					w.(http.Flusher).Flush()
					panic(http.ErrAbortHandler)
				case 2:
					if got := r.Header.Get("Range"); got != fmt.Sprintf("bytes=%d-", offset) {
						t.Errorf("Range %q for %d received", got, offset)
					}
					if offset == len(data) {
						w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
						w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
						return
					}
					http.ServeContent(w, r, "image", time.Time{}, bytes.NewReader(data))
				default:
					w.WriteHeader(400)
				}
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			a := testArtifact(srv.URL, data)
			dest := filepath.Join(privateTempDir(t), "image")
			opts := downloadOptions{idle: time.Second, backoff: time.Millisecond}
			if err := opts.download(t.Context(), srv.Client(), a, dest, 0); err != nil || calls.Load() != 2 || !matchesFile(dest, a) {
				t.Fatalf("reset after %d: %v, %d requests", offset, err, calls.Load())
			}
		})
	}
}

func TestDownloadSetupProgressIsBestEffort(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "tty")
	dir := privateTempDir(t)
	data := []byte("fixture")
	var posts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/artifact" {
			w.Write(data)
			return
		}
		var status protocol.NodeSetupStatus
		if r.URL.Path != "/v1/nodes/self/setup" || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&status) != nil {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if status.Stage != "download" || status.State != "running" || !strings.HasPrefix(status.Message, "正在下载 image (1/1)：") || strings.IndexFunc(status.Message, unicode.IsControl) >= 0 || len(status.Message) > 200 || !strings.Contains(status.Message, "预计剩余") {
			t.Errorf("unsafe progress: %+v", status)
		}
		posts.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cc, err := client.New(client.Config{URL: srv.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	a := testArtifact(srv.URL+"/artifact", data)
	var out bytes.Buffer
	opts := Options{StateDir: dir, Progress: &out, HTTPClient: srv.Client()}
	if err := prepareComponents(t.Context(), opts, Release{Artifacts: []Artifact{a}}, dir, map[string]string{"image": "image"}, protocol.NodeLimits{}, setupReporter(t.Context(), cc)); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 1 || !matchesFile(filepath.Join(dir, "image"), a) || !strings.Contains(out.String(), "\r下载 image (1/1) [") || !strings.Contains(out.String(), "100.0%") {
		t.Fatalf("posts=%d, output=%q", posts.Load(), out.String())
	}
}
