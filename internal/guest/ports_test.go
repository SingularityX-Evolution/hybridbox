package guest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcNetTCPAndTCP6(t *testing.T) {
	tcp4 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		// 0.0.0.0:22 (reserved sshd) -> filtered
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1",
		// 127.0.0.1:53 (reserved dns) -> filtered
		"   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 1002 1",
		// 127.0.0.1:3128 (reserved egress proxy) -> filtered
		"   2: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1003 1",
		// 127.0.80.1:8080 (storage bridge /24) -> filtered
		"   3: 0150007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1",
		// 127.80.0.1:8081 (storage bridge /16) -> filtered
		"   4: 0100507F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1005 1",
		// 172.30.0.2:8082 (non-loopback NIC) -> filtered
		"   5: 02001EAC:1F92 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1006 1",
		// 127.0.0.1:3000 ESTABLISHED (st=01) -> filtered
		"   6: 0100007F:0BB8 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 1007 1",
		// 127.0.0.1:3000 LISTEN -> included
		"   7: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2001 1",
		// 0.0.0.0:8000 LISTEN -> included
		"   8: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2002 1",
		// malformed lines -> ignored safely
		"   9: ZZZZZZZZ:0BB8 00000000:0000 0A 0 0 0 0 0 2003",
		"   short line",
		"  10: 0100007F:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2004 1",
	}, "\n")

	tcp6 := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		// [::1]:5173 (4x32-bit LE: 00000000 00000000 00000000 01000000) -> included
		"   0: 00000000000000000000000001000000:1435 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3001 1",
		// [::]:3000 (duplicate of IPv4 :3000) -> deduplicated
		"   1: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3002 1",
		// [::]:22 (reserved) -> filtered
		"   2: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3003 1",
		// [::ffff:127.0.80.1]:9000 -> unmaps to 127.0.80.1, filtered
		"   3: 0000000000000000FFFF00000150007F:2328 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3004 1",
		// [::ffff:127.0.0.1]:4200 -> unmaps to 127.0.0.1, allowed
		"   4: 0000000000000000FFFF00000100007F:1068 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3006 1",
		// [fe80::1]:9001 -> non-loopback IPv6, filtered
		"   5: 000080FE000000000000000001000000:2329 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3005 1",
	}, "\n")

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(tcp4), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte(tcp6), 0644); err != nil {
		t.Fatal(err)
	}

	// Fake PID 101 owning inode 2001 (node) and 3001 (vite).
	for _, p := range []struct {
		pid, fd, inode, comm string
	}{
		{"101", "5", "2001", "next-server\n"},
		{"202", "7", "3001", "vite\n"},
	} {
		fdDir := filepath.Join(root, p.pid, "fd")
		if err := os.MkdirAll(fdDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+p.inode+"]", filepath.Join(fdDir, p.fd)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p.pid, "comm"), []byte(p.comm), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// Fake unreadable PID (no fd directory) to verify graceful skip.
	if err := os.MkdirAll(filepath.Join(root, "999"), 0755); err != nil {
		t.Fatal(err)
	}

	got := listListeningPortsFrom(root)
	if len(got) != 4 {
		t.Fatalf("got %d listening ports, want 4: %+v", len(got), got)
	}
	if got[0].Port != 3000 || got[0].Address != "127.0.0.1" || got[0].Process != "next-server" {
		t.Fatalf("port 0 mismatch: %+v", got[0])
	}
	if got[1].Port != 4200 || got[1].Address != "127.0.0.1" {
		t.Fatalf("port 1 (mapped v4-in-v6) mismatch: %+v", got[1])
	}
	if got[2].Port != 5173 || got[2].Address != "::1" || got[2].Process != "vite" {
		t.Fatalf("port 2 mismatch: %+v", got[2])
	}
	if got[3].Port != 8000 || got[3].Address != "0.0.0.0" || got[3].Process != "" {
		t.Fatalf("port 3 mismatch: %+v", got[3])
	}
}
