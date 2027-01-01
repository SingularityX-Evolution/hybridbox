// Package clash translates untrusted subscriptions into a minimal, local
// configuration for a separately installed and digest-pinned mihomo.
package clash

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/egress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"gopkg.in/yaml.v3"
)

var unavailable = errors.New("private subscription or isolated mihomo unavailable")

const maxBody = 2 << 20

func valid(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && (u.Port() == "" || u.Port() == "443") && u.Fragment == ""
}
func fetch(ctx context.Context, raw string, protected []string) ([]byte, error) {
	return fetchWith(ctx, raw, protected, nil)
}
func fetchWith(ctx context.Context, raw string, protected []string, wrap func(http.RoundTripper) http.RoundTripper) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil || !valid(req.URL) {
		return nil, unavailable
	}
	req.Header.Set("User-Agent", "hbx-subscription/1")
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			pinned, err := egress.PinEndpoints(ctx, addr, protected)
			if err != nil {
				return nil, unavailable
			}
			var last error
			for i, ip := range pinned {
				budget := 30 * time.Second
				if deadline, ok := ctx.Deadline(); ok {
					budget = time.Until(deadline)
				}
				attempt, cancel := context.WithTimeout(ctx, budget/time.Duration(len(pinned)-i))
				conn, err := (&net.Dialer{}).DialContext(attempt, "tcp", ip)
				cancel()
				if err == nil {
					return conn, nil
				}
				last = err
			}
			if last != nil {
				return nil, last
			}
			return nil, unavailable
		}}
	defer tr.CloseIdleConnections()
	var rt http.RoundTripper = tr
	if wrap != nil {
		rt = wrap(tr)
	}
	redirects := 0
	c := http.Client{Transport: rt, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		next.Header.Del("Referer")
		redirects++
		if redirects > 3 || !valid(next.URL) {
			return unavailable
		}
		return nil
	}}
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		res, err := c.Do(req)
		if err == nil {
			if res.StatusCode == http.StatusOK {
				body, readErr := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
				res.Body.Close()
				if readErr == nil && len(body) <= maxBody {
					return body, nil
				}
				clear(body)
				if len(body) > maxBody || readErr == nil {
					break
				}
				err = readErr
			} else {
				res.Body.Close()
				if res.StatusCode == 502 || res.StatusCode == 503 || res.StatusCode == 504 {
					continue
				}
				break
			}
		}
		var ne net.Error
		if !(errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			break
		}
	}
	return nil, unavailable
}

// Never merge arbitrary YAML into the executable configuration. Use one
// fixed endpoint. Provider, rule, plugin, listener and dialer fields vanish.
func rewrite(ctx context.Context, body []byte, protected []string, port int, secret string) ([]byte, error) {
	var doc struct {
		Proxies []struct {
			Type, Server, Username, Password, Cipher, UUID, Network, SNI, Servername string
			Port                                                                     int
			TLS                                                                      bool
		}
	}
	if len(body) > maxBody || yaml.Unmarshal(body, &doc) != nil || len(doc.Proxies) == 0 || len(doc.Proxies) > 512 {
		return nil, unavailable
	}
	for _, n := range doc.Proxies {
		if n.Network != "" && n.Network != "tcp" {
			continue
		}
		node := map[string]any{"name": "selected", "type": n.Type, "port": n.Port, "udp": false}
		switch n.Type {
		case "socks5", "http":
			node["username"] = n.Username
			node["password"] = n.Password
			node["tls"] = n.TLS
		case "ss":
			if n.Password == "" || n.Cipher == "" || n.Cipher == "none" {
				continue
			}
			node["cipher"] = n.Cipher
			node["password"] = n.Password
		case "trojan":
			if n.Password == "" {
				continue
			}
			node["password"] = n.Password
		case "vmess", "vless":
			if n.UUID == "" {
				continue
			}
			node["uuid"] = n.UUID
			node["tls"] = n.TLS
			node["network"] = "tcp"
			if n.Type == "vmess" {
				node["cipher"] = "auto"
				node["alterId"] = 0
			}
		default:
			continue
		}
		pinned, err := egress.PinEndpoint(ctx, net.JoinHostPort(n.Server, strconv.Itoa(n.Port)), protected)
		if err != nil {
			continue
		}
		ip, _, _ := net.SplitHostPort(pinned)
		node["server"] = ip
		if n.TLS || n.Type == "trojan" {
			sni := n.SNI
			if (n.Type == "vmess" || n.Type == "vless") && n.Servername != "" {
				sni = n.Servername
			}
			if sni == "" {
				sni = n.Server
			}
			if n.Type == "vmess" || n.Type == "vless" {
				node["servername"] = sni
			} else {
				node["sni"] = sni
			}
		}
		return json.Marshal(map[string]any{
			"mode": "global", "allow-lan": false, "bind-address": "127.0.0.1", "mixed-port": port,
			"authentication": []string{"hbx:" + secret}, "external-controller": "", "log-level": "silent",
			"tun": map[string]bool{"enable": false}, "dns": map[string]bool{"enable": false},
			"profile": map[string]bool{"store-selected": false}, "proxies": []any{node},
			"proxy-groups": []any{map[string]any{"name": "GLOBAL", "type": "select", "proxies": []string{"selected"}}},
		})
	}
	return nil, unavailable
}

// Run gives the daemon exactly the lifetime of the authenticated local
// proxy. A failed launch or child exit never enters direct mode.
func Run(ctx context.Context, d *egress.Daemon, link, path, digest string) error {
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || d.Managed || d.Upstream != nil || os.Geteuid() <= 0 || !filepath.IsAbs(path) || len(digest) != 64 {
		return unavailable
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	dir, err := os.MkdirTemp("", "hbx-clash-")
	if err != nil {
		return unavailable
	}
	defer os.RemoveAll(dir)
	binary := filepath.Join(dir, "mihomo")
	src, err := os.Open(path)
	if err != nil {
		return unavailable
	}
	defer src.Close()
	dst, err := os.OpenFile(binary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if err != nil {
		return unavailable
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, sum), io.LimitReader(src, 256<<20))
	if dst.Close() != nil || err != nil || hex.EncodeToString(sum.Sum(nil)) != strings.ToLower(digest) {
		return unavailable
	}
	protected := append([]string{}, d.Protected...)
	u, err := url.Parse(d.DERPMapURL)
	if err != nil {
		return unavailable
	}
	protected = append(protected, u.Hostname())
	body, err := fetch(ctx, strings.TrimSpace(link), protected)
	if err != nil {
		return unavailable
	}
	defer clear(body)
	setup, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return unavailable
	}
	defer ln.Close()
	addr := ln.Addr().String()
	secret := protocol.NewID("auth")
	cfg, err := rewrite(setup, body, protected, ln.Addr().(*net.TCPAddr).Port, secret)
	clear(body)
	if err != nil {
		return unavailable
	}
	defer clear(cfg)
	file := filepath.Join(dir, "config.yaml")
	if os.WriteFile(file, cfg, 0600) != nil {
		return unavailable
	}
	clear(cfg)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = supervisedProxy("/usr/bin/systemd-run", binary, "-d", dir, "-f", file)
	case "darwin":
		cmd = supervisedProxy("", "/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network-bind)(allow network-bind (local ip \"localhost:*\"))", binary, "-d", dir, "-f", file)
	default:
		return unavailable
	}
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "GOMEMLIMIT=192MiB", "PATH=/usr/bin:/bin"}
	if runtime.GOOS == "linux" {
		cmd.Env = append(cmd.Env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Geteuid()))
	}
	ln.Close()
	stopProxy, err := startProxy(ctx, cmd, cancel)
	if err != nil {
		return unavailable
	}
	defer stopProxy()
	d.Upstream, err = egress.ParseUpstream("socks5h://hbx:" + secret + "@" + addr)
	if err != nil {
		return unavailable
	}
	defer d.Upstream.Clear()
	for {
		if setup.Err() != nil {
			return unavailable
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if os.Remove(file) != nil {
		return unavailable
	}
	return daemonResult(ctx, d.Run(ctx))
}

// The first cancellation wins. A parent signal stops both processes normally;
// a proxy exit must still fail closed even if shutdown follows immediately.
func daemonResult(ctx context.Context, err error) error {
	if context.Cause(ctx) == unavailable || ctx.Err() == context.DeadlineExceeded {
		return unavailable
	}
	return err
}

// systemd-run can fork and wait. Put the watcher inside its scope so the
// shell owns mihomo directly. On macOS sandbox-exec replaces itself.
func supervisedProxy(scope string, command ...string) *exec.Cmd {
	const supervise = `
exec 3<&0
parent=$$
"$@" </dev/null 3<&- &
child=$!
stop_child() {
    trap '' HUP INT TERM
    if kill -TERM "$child" 2>/dev/null; then
        sleep 0.25
        kill -KILL "$child" 2>/dev/null
    fi
    wait "$child" 2>/dev/null
}
trap stop_child HUP INT TERM
( read -r line <&3 || kill -TERM "$parent" 2>/dev/null ) &
watcher=$!
wait "$child"
result=$?
trap '' HUP INT TERM
kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
exit "$result"
`
	args := append([]string{"/bin/sh", "-c", supervise, "hbx-proxy"}, command...)
	if scope != "" {
		args = append([]string{scope, "--user", "--scope", "--quiet", "-p", "MemoryMax=256M", "-p", "TasksMax=64"}, args...)
	}
	return exec.Command(args[0], args[1:]...)
}

// Only hbx holds the write end. Even a killed parent triggers EOF.
func startProxy(ctx context.Context, cmd *exec.Cmd, cancel context.CancelCauseFunc) (func(), error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	cmd.Stdin = reader
	if err := cmd.Start(); err != nil {
		writer.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { writer.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
		cancel(unavailable)
	}()
	return func() {
		stop()
		writer.Close()
		<-done
	}, nil
}
