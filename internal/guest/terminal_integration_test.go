//go:build integration

package guest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// This is a real SSH protocol test, not a real VM/OS PTY test. It validates
// request-pty, byte input, window-change, status and cancellation independently.
func terminalSSHFixture(t *testing.T) (protocol.GuestEndpoint, <-chan protocol.TerminalRequest) {
	t.Helper()
	_, hostPrivate, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPrivate)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(private)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "sbx" || !bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	sizes := make(chan protocol.TerminalRequest, 8)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn, chans, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		for channelRequest := range chans {
			if channelRequest.ChannelType() != "session" {
				_ = channelRequest.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			channel, reqs, err := channelRequest.Accept()
			if err != nil {
				return
			}
			go func() {
				defer channel.Close()
				for req := range reqs {
					switch req.Type {
					case "pty-req":
						var p struct {
							Term                      string
							Cols, Rows, Width, Height uint32
							Modes                     string
						}
						if ssh.Unmarshal(req.Payload, &p) != nil || p.Term != "xterm-256color" {
							_ = req.Reply(false, nil)
							continue
						}
						sizes <- protocol.TerminalRequest{Cols: int(p.Cols), Rows: int(p.Rows)}
						_ = req.Reply(true, nil)
					case "window-change":
						var p struct{ Cols, Rows, Width, Height uint32 }
						if ssh.Unmarshal(req.Payload, &p) == nil {
							sizes <- protocol.TerminalRequest{Cols: int(p.Cols), Rows: int(p.Rows)}
						}
					case "shell":
						_ = req.Reply(true, nil)
						go func() {
							buf := make([]byte, 64)
							for {
								n, err := channel.Read(buf)
								if err != nil {
									return
								}
								if bytes.Contains(buf[:n], []byte("exit")) {
									_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{7}))
									_ = channel.Close()
									return
								}
								_, _ = channel.Write(append([]byte("received:"), buf[:n]...))
							}
						}()
					default:
						_ = req.Reply(false, nil)
					}
				}
			}()
		}
	}()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	known := filepath.Join(dir, "known_hosts")
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{listener.Addr().String()}, host.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return protocol.GuestEndpoint{Address: listener.Addr().String(), User: "sbx", PrivateKeyPath: keyPath, KnownHostsPath: known}, sizes
}

func TestSSHInteractivePTYResizeControlBytesAndExit(t *testing.T) {
	ep, sizes := terminalSSHFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	input := make(chan protocol.TerminalMessage, 4)
	defer close(input)
	output := make(chan protocol.TerminalMessage, 8)
	result := make(chan protocol.ExecResult, 1)
	go func() {
		r, err := NewSSH(ep).Terminal(ctx, protocol.TerminalRequest{Cols: 80, Rows: 24}, func() (protocol.TerminalMessage, error) {
			m, ok := <-input
			if !ok {
				return m, io.EOF
			}
			return m, nil
		}, func(m protocol.TerminalMessage) error { m.Data = bytes.Clone(m.Data); output <- m; return nil })
		if err != nil {
			r.Error = err.Error()
		}
		result <- r
	}()
	select {
	case m := <-output:
		if m.Type != "ready" {
			t.Fatalf("%+v", m)
		}
	case <-ctx.Done():
		t.Fatal("not ready")
	}
	if size := <-sizes; size.Cols != 80 || size.Rows != 24 {
		t.Fatalf("%+v", size)
	}
	input <- protocol.TerminalMessage{Type: "input", Data: []byte("\x03")}
	select {
	case m := <-output:
		if string(m.Data) != "received:\x03" {
			t.Fatalf("%+v", m)
		}
	case <-ctx.Done():
		t.Fatal("input not streamed")
	}
	input <- protocol.TerminalMessage{Type: "resize", Cols: 120, Rows: 40}
	select {
	case size := <-sizes:
		if size.Cols != 120 || size.Rows != 40 {
			t.Fatalf("%+v", size)
		}
	case <-ctx.Done():
		t.Fatal("no resize")
	}
	input <- protocol.TerminalMessage{Type: "input", Data: []byte("exit\r")}
	select {
	case r := <-result:
		if r.State != "completed" || r.ExitCode != 7 {
			t.Fatalf("%+v", r)
		}
	case <-ctx.Done():
		t.Fatal("no exit status")
	}
}

func TestSSHInteractivePTYCancellationIsUnknown(t *testing.T) {
	ep, _ := terminalSSHFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input := make(chan protocol.TerminalMessage)
	defer close(input)
	ready := make(chan struct{}, 1)
	result := make(chan protocol.ExecResult, 1)
	go func() {
		r, _ := NewSSH(ep).Terminal(ctx, protocol.TerminalRequest{Cols: 80, Rows: 24}, func() (protocol.TerminalMessage, error) {
			m, ok := <-input
			if !ok {
				return m, io.EOF
			}
			return m, nil
		}, func(m protocol.TerminalMessage) error {
			if m.Type == "ready" {
				ready <- struct{}{}
			}
			return nil
		})
		result <- r
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("no ready")
	}
	cancel()
	select {
	case r := <-result:
		if r.State != "unknown" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not close SSH session")
	}
}
