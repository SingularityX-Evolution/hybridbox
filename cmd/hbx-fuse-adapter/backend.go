//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os/exec"
	"strings"
)

func (r request) options(args []string) []string {
	args = append(args, "-o", "allow_other")
	if r.flags["read-only"] != "" {
		args = append(args, "-o", "ro")
	}
	return args
}

// LayerFS and JuiceFS require foreground clients with file input support.
// Never fall back to a positional connection string.
func (r request) client(s *stage, values map[string][]byte) ([]string, int) {
	args := []string{"mount", "--foreground"}
	for _, field := range strings.Fields(layouts["hbx-fuse-"+r.driver]) {
		key := strings.TrimSuffix(field, "?")
		v := r.flags[key]
		if v == "" {
			continue
		}
		args = append(args, "--"+key)
		if key == "read-only" {
			continue
		}
		if data, ok := values[key]; ok {
			path, err := s.write(key, data)
			if err != nil {
				return nil, failed
			}
			v = path
		}
		args = append(args, v)
	}
	return append(r.options(args), r.target), 0
}

func (r request) oss(s *stage, values map[string][]byte) ([]string, int) {
	id, key := values["access-key-id-file"], values["secret-access-key-file"]
	if bytes.ContainsAny(id, ":\r\n \t") || bytes.ContainsAny(key, ":\r\n \t") {
		return nil, invalid
	}
	f := r.flags
	record := bytes.Join([][]byte{[]byte(f["bucket"]), id, key}, []byte(":"))
	record = append(record, '\n')
	defer clear(record)
	passwd, err := s.write("passwd", record)
	if err != nil {
		return nil, failed
	}
	source := f["bucket"]
	if f["prefix"] != "" {
		source += ":/" + f["prefix"]
	}
	args := []string{source, r.target, "-f", "-o", "url=" + f["endpoint"], "-o", "passwd_file=" + passwd}
	if f["region"] != "" {
		args = append(args, "-o", "sigv4", "-o", "region="+f["region"])
	}
	if f["use-path-style"] != "" {
		args = append(args, "-o", "use_path_request_style")
	}
	return r.options(args), 0
}

// A scan is untrusted. Only the public key whose wire bytes match the
// independently provisioned digest can become a temporary known_hosts entry.
func pinnedKey(scan []byte, host, port, pin string) []byte {
	if port != "22" {
		host = "[" + host + "]:" + port
	}
	for _, line := range strings.Split(string(scan), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil || len(raw) == 0 {
			continue
		}
		sum := sha256.Sum256(raw)
		if pin == "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) ||
			strings.EqualFold(strings.ReplaceAll(pin, ":", ""), hex.EncodeToString(sum[:])) {
			return []byte(host + " " + fields[1] + " " + fields[2] + "\n")
		}
	}
	return nil
}

type limitedOutput struct{ data bytes.Buffer }

func (out *limitedOutput) Write(b []byte) (int, error) {
	if out.data.Len()+len(b) > maxSecret {
		return 0, unsafeFile
	}
	return out.data.Write(b)
}

func (s *stage) writeSSH(name string, data []byte) (string, error) {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return s.write(name, data)
	}
	buf := make([]byte, len(data)+1)
	defer clear(buf)
	copy(buf, data)
	buf[len(data)] = '\n'
	return s.write(name, buf)
}

func (r launcher) ssh(ctx context.Context, s *stage, values map[string][]byte) ([]string, int) {
	f := r.flags
	host := strings.Trim(f["host"], "[]")
	hosts := values["known-hosts-file"]
	if pin := f["host-key-fingerprint"]; pin != "" {
		scan := r.command(ctx, "ssh-keyscan", "-T", "5", "-p", f["port"], host)
		if scan == nil {
			return nil, unavailable
		}
		var out limitedOutput
		scan.Stdout = &out
		if scan.Run() != nil {
			return nil, untrusted
		}
		hosts = pinnedKey(out.data.Bytes(), host, f["port"], pin)
		if hosts == nil {
			return nil, untrusted
		}
	}
	identity, err := s.writeSSH("identity", values["identity-file"])
	if err != nil {
		return nil, failed
	}
	known, err := s.writeSSH("known_hosts", hosts)
	if err != nil {
		return nil, failed
	}
	// sshfs only recognizes a subset of OpenSSH's options on its command
	// line. Pass the rest through an explicit config, bypassing user defaults.
	config, err := s.write("ssh_config", []byte("ForwardAgent no\nForwardX11 no\nClearAllForwardings yes\nIdentityAgent none\nIdentitiesOnly yes\nUpdateHostKeys no\nVerifyHostKeyDNS no\nGlobalKnownHostsFile /dev/null\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"))
	if err != nil {
		return nil, failed
	}
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	source := f["user"] + "@" + host + ":" + f["remote-path"]
	args := []string{source, r.target, "-f", "-p", f["port"], "-F", config, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "IdentityFile=" + identity, "-o", "UserKnownHostsFile=" + known}
	return r.options(args), 0
}

func (r launcher) backend(ctx context.Context, s *stage, values map[string][]byte) (*exec.Cmd, int) {
	var args []string
	var code int
	switch r.driver {
	case "layerfs", "juicefs":
		args, code = r.client(s, values)
	case "ossfs":
		args, code = r.oss(s, values)
	case "sshfs":
		args, code = r.ssh(ctx, s, values)
	default:
		return nil, invalid
	}
	if code != 0 {
		return nil, code
	}
	cmd := r.command(context.WithoutCancel(ctx), r.driver, args...)
	if cmd == nil {
		return nil, unavailable
	}
	return cmd, 0
}
