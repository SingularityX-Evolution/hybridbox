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
	"strconv"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func sshFixture(t *testing.T) (protocol.GuestEndpoint, ssh.Signer) {
	t.Helper()
	_, hostPrivate, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPrivate)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(private)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "sbx" || !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn, chans, requests, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go serveFixtureForwards(conn, requests)
				for request := range chans {
					if request.ChannelType() == "session" {
						channel, reqs, err := request.Accept()
						if err != nil {
							continue
						}
						go func() {
							defer channel.Close()
							for req := range reqs {
								if req.Type != "exec" {
									_ = req.Reply(false, nil)
									continue
								}
								var command struct{ Command string }
								if ssh.Unmarshal(req.Payload, &command) != nil || (command.Command != HelperPath && command.Command != "sudo -n -- "+HelperPath) {
									_ = req.Reply(false, nil)
									continue
								}
								_ = req.Reply(true, nil)
								err := ServeHelper(context.Background(), channel, channel)
								code := uint32(0)
								if err != nil {
									code = 1
								}
								_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
								return
							}
						}()
					} else if request.ChannelType() == "direct-tcpip" {
						var target struct {
							Host       string
							Port       uint32
							Origin     string
							OriginPort uint32
						}
						if ssh.Unmarshal(request.ExtraData(), &target) != nil || target.Host != "127.0.0.1" {
							request.Reject(ssh.Prohibited, "only loopback")
							continue
						}
						up, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
						if err != nil {
							request.Reject(ssh.ConnectionFailed, "unavailable")
							continue
						}
						channel, reqs, err := request.Accept()
						if err != nil {
							up.Close()
							continue
						}
						go ssh.DiscardRequests(reqs)
						go func() {
							defer channel.Close()
							defer up.Close()
							done := make(chan struct{}, 2)
							go func() { _, _ = io.Copy(channel, up); done <- struct{}{} }()
							go func() { _, _ = io.Copy(up, channel); done <- struct{}{} }()
							<-done
						}()
					} else {
						_ = request.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}()
		}
	}()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	known := filepath.Join(dir, "known_hosts")
	if err = os.WriteFile(known, []byte(knownhosts.Line([]string{ln.Addr().String()}, host.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return protocol.GuestEndpoint{Address: ln.Addr().String(), User: "sbx", PrivateKeyPath: keyPath, KnownHostsPath: known}, host
}

func serveFixtureForwards(conn *ssh.ServerConn, requests <-chan *ssh.Request) {
	listeners := map[string]net.Listener{}
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()
	for request := range requests {
		var spec struct {
			Host string
			Port uint32
		}
		if ssh.Unmarshal(request.Payload, &spec) != nil || spec.Host != "127.0.0.1" {
			_ = request.Reply(false, nil)
			continue
		}
		address := net.JoinHostPort(spec.Host, strconv.Itoa(int(spec.Port)))
		if request.Type == "cancel-tcpip-forward" {
			if ln, ok := listeners[address]; ok {
				_ = ln.Close()
				delete(listeners, address)
			}
			_ = request.Reply(true, nil)
			continue
		}
		if request.Type != "tcpip-forward" {
			_ = request.Reply(false, nil)
			continue
		}
		ln, err := net.Listen("tcp", address)
		if err != nil {
			_ = request.Reply(false, nil)
			continue
		}
		listeners[address] = ln
		var reply []byte
		if spec.Port == 0 {
			spec.Port = uint32(ln.Addr().(*net.TCPAddr).Port)
			delete(listeners, address)
			listeners[net.JoinHostPort(spec.Host, strconv.Itoa(int(spec.Port)))] = ln
			reply = ssh.Marshal(struct{ Port uint32 }{spec.Port})
		}
		_ = request.Reply(true, reply)
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer raw.Close()
					origin := raw.RemoteAddr().(*net.TCPAddr)
					data := struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}{spec.Host, spec.Port, origin.IP.String(), uint32(origin.Port)}
					channel, reqs, err := conn.OpenChannel("forwarded-tcpip", ssh.Marshal(data))
					if err != nil {
						return
					}
					defer channel.Close()
					go ssh.DiscardRequests(reqs)
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(raw, channel); done <- struct{}{} }()
					go func() { _, _ = io.Copy(channel, raw); done <- struct{}{} }()
					<-done
				}()
			}
		}()
	}
}

func TestRealSSHReverseLinkIsolation(t *testing.T) {
	ep, _ := sshFixture(t)
	dir, err := os.MkdirTemp("/tmp", "sbx-rf-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "link.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	freePort := func() int {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		return port
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firstPort, secondPort := freePort(), freePort()
	first, err := NewSSH(ep).ReverseForward(ctx, firstPort, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewSSH(ep).ReverseForward(ctx, secondPort, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	echo := func(port int) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte("link"))
		b := make([]byte, 4)
		if _, err = io.ReadFull(c, b); err != nil || string(b) != "link" {
			t.Fatalf("%q %v", b, err)
		}
	}
	echo(firstPort)
	echo(secondPort)
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first.Done():
	case <-ctx.Done():
		t.Fatal("reverse link did not close")
	}
	echo(secondPort)
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(firstPort)), time.Second); err == nil {
		c.Close()
		t.Fatal("closed source link still accepts connections")
	}
}
func TestRealSSHHostPinAndExactExec(t *testing.T) {
	ep, _ := sshFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := NewSSH(ep)
	result, err := client.Run(ctx, protocol.ExecRequest{Argv: []string{"/bin/echo", "literal $(pwd)"}})
	if err != nil || string(result.Stdout) != "literal $(pwd)\n" {
		t.Fatalf("%+v %v", result, err)
	}
	_, bad, _ := ed25519.GenerateKey(rand.Reader)
	wrong, _ := ssh.NewSignerFromKey(bad)
	if err = os.WriteFile(ep.KnownHostsPath, []byte(knownhosts.Line([]string{ep.Address}, wrong.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Run(ctx, protocol.ExecRequest{Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("wrong guest host key was accepted")
	}
}
func TestRealSSHServiceDial(t *testing.T) {
	ep, _ := sshFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := NewSSH(ep).DialGuest(ctx, ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte("service"))
	buf := make([]byte, 7)
	if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != "service" {
		t.Fatalf("%q %v", buf, err)
	}
}

func TestSSHVerifiedManagementKeys(t *testing.T) {
	ep, host := sshFixture(t)
	public, signer, e := NewSSH(ep).VerifiedSSHKeys(t.Context())
	if e != nil || public != string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(host.PublicKey()))) || signer == "" || signer == public {
		t.Fatal("bad verified identity", e)
	}
	if e = os.WriteFile(ep.KnownHostsPath, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if public, signer, e = NewSSH(ep).VerifiedSSHKeys(t.Context()); e == nil || public != "" || signer != "" {
		t.Fatal("accepted unverified host")
	}
}
