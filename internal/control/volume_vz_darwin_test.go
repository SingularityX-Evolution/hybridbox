//go:build darwin && arm64

package control

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
)

// Opt-in. Use two independent Lima homes, mTLS identities and WAL trees.
func TestVolumeNativeVZ(t *testing.T) {
	inputs := os.Getenv("HBX_VZ_TEST_INPUTS")
	if inputs == "" {
		t.Skip("set HBX_VZ_TEST_INPUTS to the verified Lima, helper and Ubuntu image directory")
	}
	f := newFixture(t, "operator")
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	objects, err := DefaultVolumeObjects(Config{StateDir: t.TempDir()})
	check(err)
	f.s.cfg.VolumeObjects = objects
	v := createTestVolume(t, f)
	var digest string
	var blocks []uint64
	for _, epoch := range []uint64{1, 3} {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
			defer cancel()
			n := addVolumeWriter(t, f, v.ID)
			n.schedule(t, f, epoch)
			b := spec(n.node.ID, "native")
			b.ID, b.VolumeID, b.VolumeWriterEpoch, b.WorkDiskID = n.SandboxID, v.ID, epoch, protocol.NewID("disk")
			b.Project, b.Owner, b.Desired = v.Project, v.Owner, "running"
			b.Environment.Image = filepath.Join(inputs, "ubuntu.img")
			b.Environment.ImageSHA256 = "1d6bffe64b848468ac97f821d369a4846d983de1800ccf6b5ec8853e85cefc55"
			b.Environment.HelperPath = filepath.Join(inputs, "helper")
			check(put(f.s.store.db, "sandbox", b.ID, b))
			c := n.control(t, f)
			end := make(chan struct{})
			go func() {
				defer close(end)
				tick := time.NewTicker(6 * time.Second)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
						var lease protocol.NodeLease
						if e := c.Do(ctx, "POST", "/v1/nodes/self/lease", protocol.NodeLeaseRequest{InstanceID: n.InstanceID}, &lease, ""); e != nil || lease.Epoch != n.NodeLeaseEpoch {
							return
						}
					}
				}
			}()
			defer func() { cancel(); <-end }()
			state, err := os.MkdirTemp(inputs, "vm-")
			check(err)
			t.Log("isolated VM directory", state)
			limits := protocol.DefaultNodeLimits()
			limits.MinFreeDiskGiB = 1
			a := macvz.New(macvz.Config{StateDir: filepath.Join(state, "runtime"), LimaBinary: filepath.Join(inputs, "bin", "limactl"), NodeLimits: &limits})
			defer a.Close()
			defer func() {
				cleanup, finish := context.WithTimeout(context.Background(), 90*time.Second)
				defer finish()
				s, e := a.Inspect(cleanup, b.ID)
				if e == nil && s.State != "stopped" && s.State != "absent" && s.State != "deleted" {
					_, _ = a.Stop(cleanup, b.ID, true)
				}
				if e = a.DeleteCompute(cleanup, b.ID); e != nil {
					t.Error("VM cleanup", e)
					return
				}
				if e = os.RemoveAll(state); e != nil {
					t.Error(e)
				}
			}()
			if p := a.Probe(ctx); !p.BDS {
				t.Fatal("missing BDS capability", p.Reason)
			}
			binding := agent.VolumeBinding{VolumeID: v.ID, NodeID: n.node.ID, SandboxID: b.ID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: epoch}
			launch := macvz.WithVolume(ctx, ctx, b, func() (macvz.RemoteSession, error) {
				return agent.OpenManagedRemoteVolume(ctx, c, binding, state)
			})
			s, e := a.Create(launch, b)
			check(e)
			if !s.Ready {
				t.Fatal(s)
			}
			ep, e := a.Endpoint(ctx, b.ID)
			check(e)
			shell := func(command string) string {
				out, e := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+ep.KnownHostsPath, "-i", ep.PrivateKeyPath, "-p", strings.Split(ep.Address, ":")[1], "sbx@127.0.0.1", command).CombinedOutput()
				if e != nil {
					t.Fatalf("guest command: %v %s", e, out)
				}
				return strings.TrimSpace(string(out))
			}
			t.Log(shell("set -e; lsblk -no NAME,FSTYPE,MOUNTPOINT /dev/vdb; readlink -f /sys/block/vdb/device/driver; stat -c %U:%G /workspace"))
			if epoch == 1 {
				shell("dd if=/dev/urandom of=/workspace/proof bs=4096 count=2 conv=fsync status=none")
				digest = strings.Fields(shell("sha256sum /workspace/proof"))[0]
				for _, raw := range strings.Fields(shell("sync; sudo -n debugfs -R 'blocks /proof' /dev/vdb 2>/dev/null")) {
					block, err := strconv.ParseUint(raw, 10, 64)
					check(err)
					blocks = append(blocks, block)
				}
				if len(blocks) != 2 {
					t.Fatal("unexpected extent layout")
				}
			}
			if got := strings.Fields(shell("sha256sum /workspace/proof"))[0]; got != digest {
				t.Fatal("digest changed")
			}
			found := false
			check(a.ExportWorkspaceTree(ctx, b, func(entry protocol.SnapshotEntry, r io.Reader) error {
				if strings.HasSuffix(entry.Path, "proof") {
					h := sha256.New()
					if _, e := io.Copy(h, r); e != nil {
						return e
					}
					found = fmt.Sprintf("%x", h.Sum(nil)) == digest
				}
				return nil
			}))
			if !found {
				t.Fatal("snapshot missing proof")
			}
			s, e = a.Stop(ctx, b.ID, false)
			check(e)
			if s.State != "stopped" {
				t.Fatal(s)
			}
			if _, e = os.Stat(filepath.Join(state, "bds", v.ID)); !os.IsNotExist(e) {
				t.Fatal("epoch retained")
			}
			if files, _ := filepath.Glob(filepath.Join(state, "runtime/lima/_disks/*/datadisk")); len(files) != 0 {
				t.Fatal("unexpected local data disk")
			}
			got, e := projectVolume(f.s.store.db, v.ID, v.Project)
			check(e)
			if got.State != "hibernated" || got.Root == "" || got.Unsealed || got.WriterEpoch != epoch {
				t.Fatal("publication not confirmed")
			}
			t.Logf("epoch=%d snapshot SHA256=%s sequence=%d hibernated clean", epoch, digest, got.Sequence)
		}()
		if epoch == 1 {
			checkFirecrackerWorkspace(t, f, v, blocks, digest)
		}
	}
}

// Exercise the same pre-authenticated NBD stream used by Firecracker's
// kernel bridge between native VZ boots. No KVM device is required.
func checkFirecrackerWorkspace(t *testing.T, f *fixture, v protocol.Volume, blocks []uint64, digest string) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	n := addVolumeWriter(t, f, v.ID)
	n.schedule(t, f, 2)
	binding := agent.VolumeBinding{VolumeID: v.ID, NodeID: n.node.ID, SandboxID: n.SandboxID, InstanceID: n.InstanceID, NodeLeaseEpoch: n.NodeLeaseEpoch, WriterEpoch: 2}
	state := t.TempDir()
	session, err := agent.OpenManagedRemoteVolume(t.Context(), n.control(t, f), binding, state)
	check(err)
	defer session.Close()
	if session.CanInitialize() {
		t.Fatal("initialization permission survived publication")
	}
	client, server := net.Pipe()
	defer client.Close()
	check(client.SetDeadline(time.Now().Add(30 * time.Second)))
	done := make(chan error, 1)
	go func() { done <- session.ServeConn(t.Context(), server) }()
	read := func(n int) []byte {
		t.Helper()
		b := make([]byte, n)
		_, err := io.ReadFull(client, b)
		check(err)
		return b
	}
	be := binary.BigEndian
	if string(read(18)) != "NBDMAGICIHAVEOPT\x00\x03" {
		t.Fatal("invalid NBD greeting")
	}
	write := func(b []byte) { t.Helper(); _, err := client.Write(b); check(err) }
	opt := be.AppendUint64(be.AppendUint32(nil, 3), 0x49484156454f5054)
	write(be.AppendUint32(be.AppendUint32(opt, 1), 0))
	if be.Uint64(read(10)) != v.SizeBytes {
		t.Fatal("invalid kernel export size")
	}
	request := func(cmd uint16, off uint64, size uint32) {
		h := be.AppendUint16(be.AppendUint32(nil, 0x25609513), 0)
		h = be.AppendUint64(be.AppendUint16(h, cmd), 1)
		write(be.AppendUint32(be.AppendUint64(h, off), size))
	}
	page := func(block uint64) []byte {
		request(0, block*4096, 4096)
		h := read(16)
		if be.Uint32(h) != 0x67446698 || be.Uint32(h[4:]) != 0 || be.Uint64(h[8:]) != 1 {
			t.Fatal("invalid NBD read")
		}
		return read(4096)
	}
	if binary.LittleEndian.Uint16(page(0)[1080:]) != 0xef53 {
		t.Fatal("ext4 superblock missing")
	}
	hash := sha256.New()
	for _, block := range blocks {
		hash.Write(page(block))
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != digest {
		t.Fatal("physical extent digest mismatch")
	}
	request(2, 0, 0)
	check(<-done)
	check(session.Hibernate(t.Context()))
	if _, err := os.Stat(filepath.Join(state, "bds", v.ID)); !os.IsNotExist(err) {
		t.Fatal("kernel epoch retained")
	}
	t.Logf("epoch=2 Firecracker transport ext4=ef53 SHA256=%s hibernated clean", digest)
}
