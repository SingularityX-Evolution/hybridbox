package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type bridgeSession struct {
	served, hibernated, closed bool
	fail                       bool
}

func (*bridgeSession) Size() uint64 { return 4096 }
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

func TestBDSBridgeHandoff(t *testing.T) {
	for _, mode := range []string{"clean", "lost", "seal failure", "mismatch"} {
		t.Run(mode, func(t *testing.T) {
			b := protocol.Sandbox{ID: "sandbox", VolumeID: "vol-data", WorkDiskID: "work", Project: "project"}
			s := &bridgeSession{fail: mode == "seal failure"}
			src := sessionSource{t.Context(), func() (RemoteSession, error) { return s, nil }}
			ctrl, peer := net.Pipe()
			defer peer.Close()
			data, kernel := net.Pipe()
			defer kernel.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() { done <- src.serve(ctrl, data, b) }()
			target := b
			if mode == "mismatch" {
				target.VolumeID = "vol-other"
			}
			if err := binary.Write(peer, binary.BigEndian, bridgeBinding(target)); err != nil {
				t.Fatal(err)
			}
			if mode == "mismatch" {
				if <-done == nil || s.closed {
					t.Fatal("opened wrong volume")
				}
				return
			}
			var size uint64
			if err := binary.Read(peer, binary.BigEndian, &size); err != nil || size != 4096 {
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
	if calls[2].path != "/drives/rootfs" || calls[3].path != "/drives/bds-data" || calls[3].body["cache_type"] != "Writeback" || calls[4].path != "/drives/workspace" {
		t.Fatal("wrong remote drive order")
	}
	r.Blank = true
	if _, _, err := h.drivePolicy(r); err == nil {
		t.Fatal("accepted warm guest")
	}
	table, err := workspaceFstab([]byte("/dev/vda / ext4 defaults 0 1\n/dev/vdb /workspace ext4 defaults 0 2\n"))
	if err != nil || string(table) != "/dev/vda / ext4 defaults 0 1\n/dev/vdc /workspace ext4 defaults 0 2\n" {
		t.Fatal(string(table), err)
	}
	for _, invalid := range []string{"", "/dev/vdb /other ext4", "/dev/vdb /workspace ext4\n/dev/vdc /data ext4", "/dev/vdb /workspace ext4\n/dev/vdb /workspace ext4"} {
		if _, err := workspaceFstab([]byte(invalid)); err == nil {
			t.Fatal("ambiguous mount table accepted")
		}
	}
}
