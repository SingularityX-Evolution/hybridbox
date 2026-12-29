// Command hbx-fuse-adapter implements the guest side of FUSE Adapter Protocol v1.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	failed      = 1
	invalid     = 2
	unavailable = 3
	untrusted   = 4
)

// The node stages bare driver names. Only the installed guest names dispatch.
var layouts = map[string]string{
	"hbx-fuse-layerfs": "store dsn-file branch? endpoint? bucket? access-key-file? secret-key-file? read-only?",
	"hbx-fuse-juicefs": "volume meta-url-file storage? endpoint? bucket? access-key-file? secret-key-file? read-only?",
	"hbx-fuse-sshfs":   "host port user remote-path strict-host-key-checking=yes identity-file known-hosts-file? host-key-fingerprint? read-only?",
	"hbx-fuse-ossfs":   "endpoint bucket region? prefix? use-path-style? access-key-id-file secret-access-key-file read-only?",
}

type request struct {
	driver, target string
	flags          map[string]string
}

var (
	mountName   = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
	storageName = regexp.MustCompile("^[a-zA-Z0-9_]([a-zA-Z0-9_.-]{0,126}[a-zA-Z0-9_])?$")
	bucketName  = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,62}$")
	label       = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$")
)

// These paths are fixed at build time. Tests compile against a private fixture.
var dataRoot = "/data"

func hostOK(host string) bool {
	if len(host) > 253 || host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) > 63 || !label.MatchString(part) {
			return false
		}
	}
	return true
}

func portOK(raw string) bool {
	n, err := strconv.Atoi(raw)
	return err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == raw
}

func valueOK(k, v string) bool {
	if v == "" || !utf8.ValidString(v) || strings.HasPrefix(v, "-") || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return false
	}
	switch k {
	case "store", "volume", "user":
		return storageName.MatchString(v)
	case "branch":
		return len(v) <= 128 && strings.TrimSpace(v) == v
	case "storage", "region":
		return len(v) <= 64 && storageName.MatchString(v)
	case "endpoint":
		u, err := url.Parse(v)
		return len(v) <= 2048 && err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil &&
			!strings.ContainsAny(v, "?#,\\") && (u.Path == "" || u.Path == "/") && hostOK(u.Hostname()) &&
			!strings.HasSuffix(u.Host, ":") && (u.Port() == "" || portOK(u.Port()))
	case "bucket":
		return bucketName.MatchString(v) && net.ParseIP(v) == nil && !strings.Contains(v, "..")
	case "prefix":
		return len(v) <= 1024 && !filepath.IsAbs(v) && filepath.Clean(v) == v && v != "." && v != ".." && !strings.HasPrefix(v, "../")
	case "remote-path":
		return len(v) <= 4096
	case "port":
		return portOK(v)
	case "host":
		return hostOK(v) || (strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") && net.ParseIP(v[1:len(v)-1]) != nil)
	case "host-key-fingerprint":
		if len(v) > 95 {
			return false
		}
		if strings.HasPrefix(v, "SHA256:") {
			b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(v, "SHA256:"))
			return err == nil && len(b) == 32
		}
		b, err := hex.DecodeString(strings.ReplaceAll(v, ":", ""))
		return err == nil && len(b) == 32
	default:
		return strings.HasSuffix(k, "-file") && filepath.IsAbs(v) && filepath.Clean(v) == v
	}
}

func parse(argv []string) (request, bool) {
	var r request
	if len(argv) < 3 || argv[1] != "mount" {
		return r, false
	}
	name := filepath.Base(argv[0])
	layout, ok := layouts[name]
	r.target = argv[len(argv)-1]
	if !ok || !mountName.MatchString(filepath.Base(r.target)) || r.target != filepath.Join(dataRoot, filepath.Base(r.target)) {
		return r, false
	}
	r.driver = strings.TrimPrefix(name, "hbx-fuse-")
	f := make(map[string]string)
	r.flags = f
	args := argv[2 : len(argv)-1]
	for _, field := range strings.Fields(layout) {
		key := strings.TrimSuffix(field, "?")
		if len(args) == 0 || args[0] != "--"+key {
			if field == key {
				return r, false
			}
			continue
		}
		args = args[1:]
		switch key {
		case "use-path-style", "read-only", "strict-host-key-checking=yes":
			f[key] = "yes"
		default:
			if len(args) == 0 || !valueOK(key, args[0]) {
				return r, false
			}
			f[key] = args[0]
			args = args[1:]
		}
	}
	return r, len(args) == 0 && (f["access-key-file"] == "") == (f["secret-key-file"] == "") &&
		(r.driver != "sshfs" || (f["known-hosts-file"] == "") != (f["host-key-fingerprint"] == ""))
}

func main() {
	r, ok := parse(os.Args)
	code := invalid
	if ok {
		code = mount(r)
	}
	if code != 0 {
		messages := map[int]string{invalid: "invalid mount request or credential", unavailable: "required mount utility unavailable", untrusted: "host key verification failed", failed: "mount did not become ready"}
		fmt.Fprintln(os.Stderr, messages[code])
		os.Exit(code)
	}
}
