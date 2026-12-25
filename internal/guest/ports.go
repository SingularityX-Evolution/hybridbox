package guest

import (
	"bufio"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type rawListeningSocket struct {
	port    int
	address string
	inode   string
}

// ListListeningPorts inspects Linux /proc/net/tcp and /proc/net/tcp6 without
// spawning subprocesses and returns up to protocol.MaxListeningPorts sanitized,
// ascending-sorted guest listening ports.
func ListListeningPorts() []protocol.ListeningPort {
	return listListeningPortsFrom("/proc")
}

// WriteListeningPortsJSON writes the discovered listening ports as JSON.
func WriteListeningPortsJSON(out io.Writer) error {
	ports := ListListeningPorts()
	if ports == nil {
		ports = []protocol.ListeningPort{}
	}
	return json.NewEncoder(out).Encode(ports)
}

func listListeningPortsFrom(procRoot string) []protocol.ListeningPort {
	var sockets []rawListeningSocket
	if f, err := os.Open(filepath.Join(procRoot, "net", "tcp")); err == nil {
		sockets = append(sockets, parseProcNetTCP(f, false)...)
		_ = f.Close()
	}
	if f, err := os.Open(filepath.Join(procRoot, "net", "tcp6")); err == nil {
		sockets = append(sockets, parseProcNetTCP(f, true)...)
		_ = f.Close()
	}
	if len(sockets) == 0 {
		return nil
	}
	inodes := make(map[string]struct{}, len(sockets))
	for _, s := range sockets {
		if s.inode != "" && s.inode != "0" {
			inodes[s.inode] = struct{}{}
		}
	}
	inodeProcess := resolveProcInodes(procRoot, inodes)
	out := make([]protocol.ListeningPort, 0, len(sockets))
	for _, s := range sockets {
		out = append(out, protocol.ListeningPort{
			Port:    s.port,
			Address: s.address,
			Process: inodeProcess[s.inode],
		})
	}
	return protocol.SanitizeListeningPorts(out, nil)
}

// parseProcNetTCP parses /proc/net/tcp (ipv6=false) or /proc/net/tcp6 (ipv6=true).
// Only TCP_LISTEN (st == 0A) sockets bound to 0.0.0.0, 127.0.0.1, ::, or ::1
// on non-reserved ports are returned.
func parseProcNetTCP(r io.Reader, ipv6 bool) []rawListeningSocket {
	var out []rawListeningSocket
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		// st == 0A is TCP_LISTEN.
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		addrStr, port, ok := parseProcLocalAddr(fields[1], ipv6)
		if !ok || protocol.IsReservedGuestPort(port) {
			continue
		}
		out = append(out, rawListeningSocket{
			port:    port,
			address: addrStr,
			inode:   fields[9],
		})
	}
	return out
}

func parseProcLocalAddr(field string, ipv6 bool) (string, int, bool) {
	ipHex, portHex, ok := strings.Cut(field, ":")
	if !ok || len(portHex) == 0 || len(portHex) > 4 {
		return "", 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || portVal < 1 || portVal > 65535 {
		return "", 0, false
	}
	var ip netip.Addr
	if !ipv6 {
		if len(ipHex) != 8 {
			return "", 0, false
		}
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return "", 0, false
		}
		// Linux /proc/net/tcp formats IPv4 addresses as a 32-bit little-endian integer on x86_64/arm64.
		ip = netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
	} else {
		if len(ipHex) != 32 {
			return "", 0, false
		}
		var raw [16]byte
		for i := 0; i < 4; i++ {
			w, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return "", 0, false
			}
			// Linux /proc/net/tcp6 formats IPv6 addresses as four 32-bit little-endian words on x86_64/arm64.
			raw[i*4+0] = byte(w)
			raw[i*4+1] = byte(w >> 8)
			raw[i*4+2] = byte(w >> 16)
			raw[i*4+3] = byte(w >> 24)
		}
		ip = netip.AddrFrom16(raw).Unmap()
	}
	// Explicitly exclude storage bridge loopback ranges (127.0.80.0/24 and 127.80.0.0/16)
	// and any non-loopback/non-wildcard bind address.
	addr := ip.String()
	switch addr {
	case "0.0.0.0", "127.0.0.1", "::", "::1":
		return addr, int(portVal), true
	default:
		return "", 0, false
	}
}

// resolveProcInodes matches socket inodes against readable /proc/<pid>/fd symlinks
// and reads /proc/<pid>/comm (never /proc/<pid>/cmdline). Unreadable PIDs are
// silently skipped.
func resolveProcInodes(procRoot string, wanted map[string]struct{}) map[string]string {
	result := make(map[string]string, len(wanted))
	if len(wanted) == 0 {
		return result
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		if len(wanted) == 0 {
			break
		}
		if !entry.IsDir() || !isNumericName(entry.Name()) {
			continue
		}
		pidDir := filepath.Join(procRoot, entry.Name())
		fds, err := os.ReadDir(filepath.Join(pidDir, "fd"))
		if err != nil {
			continue
		}
		var matched []string
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(pidDir, "fd", fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			if _, ok := wanted[inode]; ok {
				matched = append(matched, inode)
			}
		}
		if len(matched) == 0 {
			continue
		}
		comm := readProcComm(filepath.Join(pidDir, "comm"))
		for _, inode := range matched {
			if comm != "" {
				result[inode] = comm
			}
			delete(wanted, inode)
		}
	}
	return result
}

func readProcComm(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func isNumericName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}
