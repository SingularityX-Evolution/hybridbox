package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type bridgeSession struct {
	served, hibernated, closed bool
	fail                       bool
}

func (*bridgeSession) CanInitialize() bool { return true }
func (*bridgeSession) Size() uint64        { return 4096 }
func (s *bridgeSession) ServeConn(ctx context.Context, c net.Conn) error {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_, err := io.Copy(io.Discard, c)
	s.served = true
	return err
}
func (s *bridgeSession) Hibernate(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok || !s.served || s.closed || s.fail {
		return errors.New("cannot seal")
	}
	s.hibernated = true
	return nil
}
func (s *bridgeSession) Close() error { s.closed = true; return nil }

func TestBDSBridgePairing(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "handoff"
		if cancel {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			// Keep the socket name below the platform's sun_path limit.
			dir, err := os.MkdirTemp("", "bridge-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "sock")}
			l, err := net.ListenUnix("unix", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			b := protocol.Sandbox{ID: "sandbox", VolumeID: "vol-data", WorkDiskID: "work", Project: "project"}
			session := new(bridgeSession)
			src := sessionSource{t.Context(), func() (RemoteSession, error) { return session, nil }}
			// Inject only the credential lookup. Dial and accept real sockets
			// in FIFO order and wait for both the listener and session to exit.
			ids := make(chan int32, 32)
			peer := func(c *net.UnixConn, uid int) (int32, error) {
				pid := <-ids
				if uid != 0 || pid < 0 {
					return 0, errors.New("wrong uid")
				}
				return pid, nil
			}
			done := make(chan error, 1)
			go func() {
				ctrl, data, err := acceptBridge(l, b, peer)
				if err == nil {
					err = src.serve(ctrl, data)
				}
				done <- err
			}()
			dial := func(pid int32) *net.UnixConn {
				t.Helper()
				ids <- pid
				c, err := net.DialUnix("unix", nil, addr)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return c
			}
			closed := func(c *net.UnixConn) {
				t.Helper()
				if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatal("peer not closed", err)
				}
			}
			bind := func(pid int32, target protocol.Sandbox) *net.UnixConn {
				t.Helper()
				c := dial(pid)
				if err := binary.Write(c, binary.BigEndian, bridgeBinding(target)); err != nil {
					t.Fatal(err)
				}
				return c
			}
			closed(dial(-1))
			closed(dial(0))
			early := dial(11)
			if err := early.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			closed(early)
			wrong := b
			wrong.VolumeID = "vol-other"
			closed(bind(12, wrong))
			stray := bind(13, b)
			control := bind(14, b)
			closed(dial(-2))
			closed(bind(15, wrong))
			if cancel {
				l.Close()
				closed(control)
			} else {
				data := dial(14)
				var size workspaceLayout
				if err := binary.Read(control, binary.BigEndian, &size); err != nil || size.Size != session.Size() || !size.Initialize {
					t.Fatal(size, err)
				}
				data.Close()
				if _, err := control.Write([]byte{sealRequest}); err != nil {
					t.Fatal(err)
				}
				var ack [1]byte
				if _, err := io.ReadFull(control, ack[:]); err != nil || ack[0] != sealComplete {
					t.Fatal("handoff", err)
				}
				closed(control)
			}
			closed(stray)
			select {
			case err := <-done:
				if cancel && !errors.Is(err, net.ErrClosed) || !cancel && err != nil || session.closed == cancel || session.hibernated == cancel {
					t.Fatal("unexpected bridge result", session, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("bridge did not exit")
			}
			if _, err := os.Lstat(addr.Name); !os.IsNotExist(err) {
				t.Fatal("listener still present", err)
			}
		})
	}
}

func TestBDSBridgeHandoff(t *testing.T) {
	for _, mode := range []string{"clean", "lost", "seal failure"} {
		t.Run(mode, func(t *testing.T) {
			s := &bridgeSession{fail: mode == "seal failure"}
			src := sessionSource{t.Context(), func() (RemoteSession, error) { return s, nil }}
			ctrl, peer := net.Pipe()
			defer peer.Close()
			data, kernel := net.Pipe()
			defer kernel.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() { done <- src.serve(ctrl, data) }()
			var size workspaceLayout
			if err := binary.Read(peer, binary.BigEndian, &size); err != nil || size.Size != 4096 || !size.Initialize {
				t.Fatal(size, err)
			}
			if mode == "lost" {
				peer.Close()
			} else {
				kernel.Close()
				if _, err := peer.Write([]byte{sealRequest}); err != nil {
					t.Fatal(err)
				}
				var ack [1]byte
				_, err := io.ReadFull(peer, ack[:])
				if (err == nil && ack[0] == sealComplete) != (mode == "clean") {
					t.Fatal("incorrect handoff result", err)
				}
			}
			if err := <-done; (err == nil) != (mode == "clean") || !s.closed || s.hibernated != (mode == "clean") {
				t.Fatal(err, s)
			}
		})
	}
}

func TestBDSRemoteLaunch(t *testing.T) {
	h := Helper{}
	r := fcRecord{CoW: protocol.CoWModeCopy, Sandbox: protocol.Sandbox{ID: "sandbox", VolumeID: "vol-data", Runtime: "linux-firecracker"}}
	if _, enabled, err := h.drivePolicy(r); !enabled || err == nil {
		t.Fatal("accepted unconfigured remote volume")
	}
	h.Config = HostConfig{UID: 300, AgentUID: 301, BDSSlots: []int{2, 3}, BDSHelperSHA256: strings.Repeat("a", 64)}
	if policy, enabled, err := h.drivePolicy(r); !enabled || err != nil || !policy.SealOnStop {
		t.Fatal(policy, err)
	}
	calls := h.bootCalls(r)
	if calls[2].path != "/drives/rootfs" || calls[3].path != "/drives/bds_data" || calls[3].body["cache_type"] != "Writeback" || len(calls) != 5 || calls[4].path != "/network-interfaces/eth0" {
		t.Fatal("wrong remote drive order")
	}
	r.Blank = true
	if _, _, err := h.drivePolicy(r); err == nil {
		t.Fatal("accepted warm guest")
	}
	table, err := workspaceFstab([]byte("/dev/vda / ext4 defaults 0 1\n/dev/vdb /workspace ext4 defaults 0 2\n"))
	if err != nil || string(table) != "/dev/vda / ext4 defaults 0 1\n/dev/vdb /workspace ext4 noauto,nodev,nosuid 0 0\n" {
		t.Fatal(string(table), err)
	}
	for _, invalid := range []string{"", "/dev/vdb /other ext4", "/dev/vdb /workspace ext4\n/dev/vdc /data ext4", "/dev/vdb /workspace ext4\n/dev/vdb /workspace ext4"} {
		if _, err := workspaceFstab([]byte(invalid)); err == nil {
			t.Fatal("ambiguous mount table accepted")
		}
	}
}
