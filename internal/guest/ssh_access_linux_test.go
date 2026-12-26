package guest

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestSSHInetdSocket(t *testing.T) {
	c, f, e := sshPair(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	defer f.Close()
	other, e := net.FileConn(f)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if c.LocalAddr().String() != other.RemoteAddr().String() || other.LocalAddr().String() != c.RemoteAddr().String() {
		t.Fatal("wrong peer")
	}
	c.SetDeadline(time.Now().Add(time.Second))
	other.SetDeadline(time.Now().Add(time.Second))
	if _, e = other.Write([]byte("SSH-2.0")); e != nil {
		t.Fatal(e)
	}
	banner := make([]byte, 7)
	if _, e = io.ReadFull(c, banner); e != nil || string(banner) != "SSH-2.0" {
		t.Fatal("wrong socket data")
	}
	for _, raw := range [][]byte{nil, {0, 0, 0, 0}, {0, 0, 32, 0}, {0, 0, 0, 2, '{', '}'}} {
		var out bytes.Buffer
		if ServeSSH(t.Context(), bytes.NewReader(raw), &out) == nil || out.Len() != 0 {
			t.Fatal("invalid preamble emitted protocol bytes")
		}
	}
}
