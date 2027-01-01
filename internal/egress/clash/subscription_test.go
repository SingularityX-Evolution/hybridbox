package clash

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOnlyPinnedProxies(t *testing.T) {
	raw := []byte("mode: direct\nexternal-controller: 0.0.0.0:8080\nproxy-providers: {bad: {url: 'https://bad.example'}}\nrules: [DIRECT]\nproxies:\n  - {name: DIRECT, type: socks5, server: 8.8.8.8, port: 7891, dialer-proxy: DIRECT}\n")
	cfg, err := rewrite(t.Context(), raw, nil, 50123, "local-auth")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"DIRECT", "rules", "providers", "dialer-proxy", "bad.example", "0.0.0.0"} {
		if strings.Contains(string(cfg), field) {
			t.Error(field)
		}
	}
	for _, field := range []string{"127.0.0.1", "GLOBAL", "global", "hbx:local-auth", "8.8.8.8", "50123"} {
		if !strings.Contains(string(cfg), field) {
			t.Error(field)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "192.168.1.2"} {
		if _, err := rewrite(t.Context(), []byte(strings.ReplaceAll(string(raw), "8.8.8.8", host)), nil, 50123, "secret"); err == nil {
			t.Fatal(host)
		}
	}
	for _, link := range []string{"http://example.org", "https://example.org:444", "https://x:y@example.org"} {
		u, _ := url.Parse(link)
		if valid(u) {
			t.Fatal("invalid URL")
		}
	}
	if _, err := rewrite(t.Context(), make([]byte, maxBody+1), nil, 1, ""); err == nil {
		t.Fatal("oversize YAML")
	}
}

type redirectTransport func(*http.Request) (*http.Response, error)

func (f redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSubscriptionRedirectLimits(t *testing.T) {
	for _, tc := range []struct {
		hops, size int
		target     string
		ok         bool
	}{
		{3, maxBody, "https://next.example/sub", true}, {4, 1, "https://next.example/sub", false}, {1, 1, "https://next.example:444/sub", false}, {0, maxBody + 1, "", false},
	} {
		calls := 0
		tr := redirectTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Referer") != "" {
				t.Fatal("leaked referer")
			}
			calls++
			res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Repeat("x", tc.size))), Request: r}
			if calls <= tc.hops {
				res.StatusCode = 302
				res.Header.Set("Location", tc.target)
			}
			return res, nil
		})
		_, err := fetchWith(t.Context(), "https://example.org/sub?private=1", nil, func(http.RoundTripper) http.RoundTripper { return tr })
		if (err == nil) != tc.ok || calls > 4 {
			t.Fatal(tc, err, calls)
		}
	}
	for _, target := range []string{"https://127.0.0.1/sub", "https://sub.blocked.example/sub"} {
		wrap := func(real http.RoundTripper) http.RoundTripper {
			return redirectTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "example.org" {
					return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{target}}, Body: http.NoBody, Request: r}, nil
				}
				return real.RoundTrip(r)
			})
		}
		if _, err := fetchWith(t.Context(), "https://example.org/start", []string{" .BLOCKED.example "}, wrap); err == nil {
			t.Fatal(target)
		}
	}
}
func TestSubscriptionSkipsPlaceholder(t *testing.T) {
	raw := []byte("proxies:\n  - {type: http, server: 127.0.0.1, port: 7890}\n  - {type: vless, server: 8.8.8.8, port: 443, uuid: id, tls: true, servername: cdn.example}\n")
	cfg, err := rewrite(t.Context(), raw, nil, 7891, "secret")
	if err != nil || !strings.Contains(string(cfg), `"servername":"cdn.example"`) {
		t.Fatal(err)
	}
}

func TestSubscriptionRetryBudget(t *testing.T) {
	for _, status := range []int{403, 503, 504} {
		calls := 0
		body, err := fetchWith(t.Context(), "https://example.org/sub", nil, func(base http.RoundTripper) http.RoundTripper {
			tr := base.(*http.Transport)
			if tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 15*time.Second {
				t.Fatal("missing subscription phase timeouts")
			}
			return redirectTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if d, ok := r.Context().Deadline(); !ok || time.Until(d) < 25*time.Second || time.Until(d) > 30*time.Second {
					t.Fatal("wrong subscription deadline")
				}
				code := status
				if calls == 2 {
					code = 200
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})
		})
		if status == 403 {
			if calls != 1 || err == nil {
				t.Fatal("retried denial")
			}
		} else if calls != 2 || err != nil || string(body) != "ok" {
			t.Fatal("retry failed")
		}
	}
}

func TestManagedProxyShutdown(t *testing.T) {
	signal := errors.New("parent stopped")
	parent, stop := context.WithCancelCause(t.Context())
	ctx, exited := context.WithCancelCause(parent)
	stop(signal)
	exited(unavailable)
	if err := daemonResult(ctx, nil); err != nil {
		t.Fatalf("graceful shutdown: %v", err)
	}
	failure := errors.New("daemon failed")
	if daemonResult(ctx, failure) != failure {
		t.Fatal("shutdown hid daemon failure")
	}

	parent, stop = context.WithCancelCause(t.Context())
	ctx, exited = context.WithCancelCause(parent)
	exited(unavailable)
	stop(signal)
	if daemonResult(ctx, nil) != unavailable {
		t.Fatal("parent cancellation hid proxy exit")
	}
}

func TestProxyLifetime(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Unix launcher")
	}
	for _, mode := range []string{"cancel", "return", "exit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			file := filepath.Join(t.TempDir(), "pid")
			cmd := supervisedProxy("", "/bin/sh", "-c", `echo $$ > "$1"; exec /bin/sleep 30`, "proxy", file)
			if mode == "exit" {
				cmd = supervisedProxy("", "/bin/sh", "-c", "exit 1")
			}
			stop, err := startProxy(ctx, cmd, cancel)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if mode == "exit" {
				select {
				case <-ctx.Done():
					if context.Cause(ctx) != unavailable {
						t.Fatal("lost child exit")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("child exit not observed")
				}
				return
			}
			var pid int
			for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(10 * time.Millisecond) {
				raw, _ := os.ReadFile(file)
				pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
				if pid > 0 {
					break
				}
			}
			if pid <= 0 {
				t.Fatal("proxy did not start")
			}
			if mode == "cancel" {
				cancel(nil)
			}
			stop()
			p, err := os.FindProcess(pid)
			if err == nil {
				defer p.Release()
				if err := p.Signal(syscall.Signal(0)); err == nil {
					t.Fatal("proxy survived daemon shutdown")
				}
			}
		})
	}
}

func TestProxyScopePipeEOF(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Unix launcher")
	}
	// Keep the outer process alive while it waits for the scope command.
	// Preserve stdin explicitly for the asynchronous child in a noninteractive shell.
	const stub = `#!/bin/sh
test "$1" = --user && test "$2" = --scope || exit 2
shift 7
exec 4<&0
"$@" <&4 4<&- &
wait "$!"
`
	const payload = `
test /dev/fd/0 -ef /dev/null || exit 3
test ! -e /dev/fd/3 || exit 4
if test "$2" = stubborn; then trap '' TERM; fi
echo $$ > "$1"
exec /bin/sleep 10
`
	for _, mode := range []string{"normal", "stubborn"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			scope, file := filepath.Join(dir, "scope"), filepath.Join(dir, "payload.pid")
			if err := os.WriteFile(scope, []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := supervisedProxy(scope, "/bin/sh", "-c", payload, "proxy", file, mode)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			stop, err := startProxy(ctx, cmd, cancel)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			var pid int
			for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(10 * time.Millisecond) {
				raw, _ := os.ReadFile(file)
				pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
				if pid > 0 {
					break
				}
			}
			if pid <= 0 || pid == cmd.Process.Pid {
				t.Fatal("missing distinct payload or leaked pipe descriptor")
			}
			child, err := os.FindProcess(pid)
			if err != nil || child.Signal(syscall.Signal(0)) != nil || cmd.Process.Signal(syscall.Signal(0)) != nil {
				t.Fatal("scope and payload must both be alive before EOF")
			}
			defer child.Release()
			start := time.Now()
			stop()
			if time.Since(start) >= 2*time.Second || cmd.ProcessState == nil || child.Signal(syscall.Signal(0)) == nil {
				t.Fatal("scope or payload survived pipe EOF")
			}
		})
	}
}
