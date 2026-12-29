package bds

import (
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestProxyScopeAndRanges(t *testing.T) {
	key := sha256.Sum256([]byte("body"))
	for _, tc := range []struct {
		status         int
		interval, data string
		fence, ok      bool
	}{
		{206, "bytes 1-2/4", "od", false, true}, {200, "bytes 1-2/4", "od", false, false},
		{206, "bytes 0-1/4", "bo", false, false}, {206, "bytes 1-2/5", "od", false, false},
		{206, "bytes 1-2/4", "o", false, false}, {206, "bytes 1-2/4", "ody", false, false},
		{403, "", "", true, false}, {409, "", "", true, false},
	} {
		revoked := false
		p := ProxyBackend{Lease: "bound", Path: "/objects", Revoke: func() { revoked = true }, Do: func(r *http.Request) (*http.Response, error) {
			if r.Header.Get(LeaseHeader) != "bound" || len(r.Header.Values("Authorization")) != 0 {
				t.Fatal("wrong identity")
			}
			if r.Method == "HEAD" {
				return &http.Response{StatusCode: 200, ContentLength: 4, Body: http.NoBody}, nil
			}
			if r.Header.Get("Range") != "bytes=1-2" {
				t.Fatal("wrong range")
			}
			return &http.Response{StatusCode: tc.status, ContentLength: 2, Header: http.Header{"Content-Range": {tc.interval}}, Body: io.NopCloser(strings.NewReader(tc.data))}, nil
		}}
		data, err := p.GetRange(t.Context(), key, 1, 2)
		if (err == nil) != tc.ok || tc.ok && string(data) != "od" || revoked != tc.fence || errors.Is(err, ErrFenced) != tc.fence {
			t.Fatal(tc, err)
		}
	}
}

func TestProxyErrorDrain(t *testing.T) {
	data := []byte("immutable")
	key := sha256.Sum256(data)
	peers := make(chan string, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		peers <- r.RemoteAddr
		http.Error(w, "storage unavailable", http.StatusBadGateway)
	}))
	defer server.Close()
	p := ProxyBackend{Lease: "bound", Path: server.URL, Do: server.Client().Do}
	for range 2 {
		if err := p.PutImmutable(t.Context(), key, data); !errors.Is(err, errProxy) {
			t.Fatal(err)
		}
	}
	if <-peers != <-peers {
		t.Fatal("transient errors discarded the HTTP connection")
	}
	for _, status := range []int{204, 502, 409} {
		body := strings.NewReader(strings.Repeat("x", 8192))
		p.Do = func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(body)}, nil
		}
		_, err := p.Head(t.Context(), key)
		if status == 204 {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("missing object", err)
			}
			continue
		}
		want := errProxy
		if status == 409 {
			want = ErrFenced
		}
		if !errors.Is(err, want) || errors.Is(err, os.ErrNotExist) || body.Len() != 4096 {
			t.Fatal(status, err, body.Len())
		}
	}
}

func TestProxyS3Prefixes(t *testing.T) {
	base, _ := emulate(t)
	a, err := base.Scoped("bds/project/vol-a")
	must(t, err)
	b, err := base.Scoped("bds/project/vol-b")
	must(t, err)
	data := []byte("isolated")
	k := sha256.Sum256(data)
	must(t, a.PutImmutable(t.Context(), k, data))
	if _, err = b.Head(t.Context(), k); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cross-volume object", err)
	}
	for _, path := range []string{"../vol-a", "bds//vol-a", "bds/%2e%2e/vol-a"} {
		if _, err = base.Scoped(path); err == nil {
			t.Fatal("accepted noncanonical prefix")
		}
	}
}
