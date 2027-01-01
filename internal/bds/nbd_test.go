package bds

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func options(t *testing.T, b ObjectBackend, epoch uint64) Options {
	return Options{Backend: b, Directory: t.TempDir(), VolumeID: "disk", WriterEpoch: epoch, Size: 16 * PageSize, Create: epoch == 1}
}

// Fixtures that exercise segment range failures must retain an external
// segment even when the mutation fits in the inline tail.
func segmentOptions(t *testing.T, b ObjectBackend, epoch uint64) Options {
	t.Helper()
	o := options(t, b, epoch)
	o.DisableInline = true
	return o
}

func mount(t *testing.T, o Options) *Volume {
	t.Helper()
	v, err := Open(t.Context(), o)
	must(t, err)
	t.Cleanup(func() { must(t, v.Close()) })
	return v
}

func seal(t *testing.T, v *Volume) Digest {
	t.Helper()
	root, err := v.Seal(t.Context())
	must(t, err)
	return root
}

// A small independent fixed-newstyle test peer. Exercise the wire on TCP,
// including padding, cookies, errno, pipelining and transport shutdown.
type peer struct {
	t *testing.T
	net.Conn
	done   chan error
	cookie uint64
}

func dial(t *testing.T, v *Volume, flags uint32) *peer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { ln.Close() })
	done := make(chan error, 1)
	go func() {
		c, e := ln.Accept()
		if e == nil {
			e = v.ServeConn(t.Context(), c)
		}
		done <- e
	}()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), 3*time.Second)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	must(t, c.SetDeadline(time.Now().Add(15*time.Second)))
	p := &peer{t: t, Conn: c, done: done}
	if string(p.read(18)) != "NBDMAGICIHAVEOPT\x00\x03" {
		t.Fatal("invalid greeting")
	}
	p.send(flags)
	return p
}

func (p *peer) read(n int) []byte {
	p.t.Helper()
	data := make([]byte, n)
	_, err := io.ReadFull(p, data)
	must(p.t, err)
	return data
}

func (p *peer) send(parts ...any) {
	p.t.Helper()
	var b bytes.Buffer
	for _, part := range parts {
		must(p.t, binary.Write(&b, binary.BigEndian, part))
	}
	_, err := p.Write(b.Bytes())
	must(p.t, err)
}

func (p *peer) option(code uint32, data []byte) {
	p.send([]byte("IHAVEOPT"), code, uint32(len(data)), data)
}

func (p *peer) reply(code, kind uint32, n int) []byte {
	p.t.Helper()
	b := p.read(20)
	if order.Uint64(b) != 0x3e889045565a9 || order.Uint32(b[8:]) != code ||
		order.Uint32(b[12:]) != kind || order.Uint32(b[16:]) != uint32(n) {
		p.t.Fatalf("option reply %x", b)
	}
	return p.read(n)
}

func connect(t *testing.T, v *Volume) *peer {
	t.Helper()
	p := dial(t, v, 3)
	p.option(7, []byte{0, 0, 0, 0, 0, 1, 0, 3})
	info := p.reply(7, 3, 12)
	if order.Uint16(info) != 0 || order.Uint64(info[2:]) != v.opts.Size || order.Uint16(info[10:]) != 45 {
		t.Fatalf("export %x", info)
	}
	sizes := p.reply(7, 3, 14)
	if !bytes.Equal(sizes, []byte{0, 3, 0, 0, 0, 1, 0, 0, 16, 0, 2, 0, 0, 0}) {
		t.Fatalf("block sizes %x", sizes)
	}
	p.reply(7, 1, 0)
	return p
}

func (p *peer) submit(cmd, flags uint16, off uint64, n uint32, data []byte) uint64 {
	p.cookie++
	p.send(uint32(0x25609513), flags, cmd, p.cookie, off, n, data)
	return p.cookie
}

func (p *peer) expect(cookie uint64, errno uint32) {
	p.t.Helper()
	h := p.read(16)
	if order.Uint32(h) != 0x67446698 || order.Uint32(h[4:]) != errno || order.Uint64(h[8:]) != cookie {
		p.t.Fatalf("simple reply %x, want errno %d cookie %d", h, errno, cookie)
	}
}

func (p *peer) command(cmd, flags uint16, off uint64, n uint32, data []byte, errno uint32) []byte {
	p.t.Helper()
	p.expect(p.submit(cmd, flags, off, n, data), errno)
	if cmd == 0 && errno == 0 {
		return p.read(int(n))
	}
	return nil
}

func (p *peer) finish(want error) {
	p.t.Helper()
	select {
	case err := <-p.done:
		if !errors.Is(err, want) {
			p.t.Fatalf("serve returned %v, want %v", err, want)
		}
	case <-time.After(5 * time.Second):
		p.t.Fatal("server did not terminate")
	}
	p.Close()
}

func (p *peer) disconnect() {
	p.submit(2, 0, 0, 0, nil)
	p.finish(nil)
}

func TestNegotiationAndBounds(t *testing.T) {
	v := mount(t, options(t, NewMemoryBackend(), 1))
	p := dial(t, v, 1)
	p.option(1, []byte("disk"))
	export := p.read(134)
	if order.Uint64(export) != v.opts.Size || order.Uint16(export[8:]) != 45 || !bytes.Equal(export[10:], make([]byte, 124)) {
		t.Fatal("export padding")
	}
	p.command(0, 0, ^uint64(0)-2, 4, nil, 22)
	p.command(1, 0, v.opts.Size-1, 2, []byte{1, 2}, 28)
	p.command(1, 2, 0, 1, []byte{9}, 22)
	p.command(4, 0, v.opts.Size, 1, nil, 22)
	p.command(3, 0, 1, 0, nil, 22)
	p.command(0, 0, 0, 0, nil, 22)
	p.command(0, 0, 0, ^uint32(0), nil, 22)
	p.command(99, 0, 0, 1, nil, 22)
	p.command(3, 0, 0, 0, nil, 0)
	p.disconnect()

	p = dial(t, v, 3)
	p.option(8, nil)
	p.reply(8, 0x80000001, 0)
	p.option(7, []byte{255, 255, 255, 255, 0, 1})
	p.reply(7, 0x80000003, 0)
	p.option(7, []byte{0, 0, 0, 1, 65, 0, 0})
	p.reply(7, 0x80000006, 0)
	p.option(6, make([]byte, 6))
	p.reply(6, 3, 12)
	p.reply(6, 1, 0)
	p.option(2, nil)
	p.reply(2, 1, 0)
	p.finish(nil)

	p = dial(t, v, 3)
	p.send([]byte("IHAVEOPT"), uint32(1), ^uint32(0))
	p.finish(errProtocol)
	p = connect(t, v)
	p.submit(1, 0, 0, ^uint32(0), nil)
	p.finish(errProtocol)
}

func TestNBDCommandFlags(t *testing.T) {
	v := mount(t, options(t, NewMemoryBackend(), 1))
	p := connect(t, v)
	p.command(cmdRead, flagFUA, 0, 1, nil, nbdEINVAL)
	p.command(cmdFlush, flagFUA, 0, 0, nil, 0)
	p.submit(cmdDisc, flagFUA, 0, 0, nil)
	p.finish(errProtocol)
}

func TestNBDRoundTrip(t *testing.T) {
	b := NewMemoryBackend()
	v := mount(t, options(t, b, 1))
	p := connect(t, v)
	r := rand.New(rand.NewSource(100))
	want := make([]byte, v.opts.Size)
	r.Read(want)
	p.command(1, 1, 0, uint32(len(want)), want, 0)
	for i := range 64 {
		n := r.Intn(2*PageSize) + 1
		off := r.Intn(len(want) - n + 1)
		data := make([]byte, n)
		r.Read(data)
		copy(want[off:], data)
		p.command(1, uint16(i%2), uint64(off), uint32(n), data, 0)
		if i%4 == 0 {
			p.command(3, 0, 0, 0, nil, 0)
		}
		if got := p.command(0, 0, uint64(off), uint32(n), nil, 0); !bytes.Equal(got, data) {
			t.Fatalf("write %d mismatch", i)
		}
	}
	a := p.submit(1, 0, 0, 3, []byte("abc"))
	b2 := p.submit(1, 1, 1, 3, []byte("123"))
	f := p.submit(3, 0, 0, 0, nil)
	p.expect(a, 0)
	p.expect(b2, 0)
	p.expect(f, 0)
	copy(want, "a123")
	p.disconnect()
	seal(t, v)
	child := mount(t, options(t, b, 2))
	p = connect(t, child)
	if got := p.command(0, 0, 0, uint32(len(want)), nil, 0); !bytes.Equal(got, want) {
		t.Fatal("parent mismatch")
	}
	p.command(4, 1, PageSize-13, 2*PageSize+42, nil, 0)
	clear(want[PageSize-13 : 3*PageSize+29])
	p.disconnect()
	seal(t, child)
	cold := mount(t, options(t, b, 3))
	for _, n := range []uint64{1, 2} {
		if e, ok := cold.index.Pages[n]; !ok || e != (extent{}) {
			t.Fatal("missing trim tombstone")
		}
	}
	p = connect(t, cold)
	if got := p.command(0, 0, 0, uint32(len(want)), nil, 0); !bytes.Equal(got, want) {
		t.Fatal("trim resurrected parent data")
	}
	p.disconnect()
}

func TestColdReadFaults(t *testing.T) {
	for _, fault := range []string{"404", "short", "bit"} {
		t.Run(fault, func(t *testing.T) {
			b := NewMemoryBackend()
			v := mount(t, segmentOptions(t, b, 1))
			must(t, v.Write(t.Context(), 0, []byte("nonzero"), true))
			seal(t, v)
			key := v.index.Pages[0].Segment
			var calls atomic.Int32
			b.SetFaults(Faults{Range: func(k Digest, off int64, p []byte) ([]byte, error) {
				if k != key {
					return p, nil
				}
				calls.Add(1)
				if off != 12 || len(p) != PageSize {
					return nil, errors.New("not a page range")
				}
				switch fault {
				case "404":
					return nil, os.ErrNotExist
				case "short":
					return p[:len(p)/2], nil
				default:
					p[0] ^= 1
					return p, nil
				}
			}})
			cold := mount(t, options(t, b, 2))
			if calls.Load() != 0 {
				t.Fatal("mount read a segment")
			}
			p := connect(t, cold)
			p.command(0, 0, 0, 7, nil, 5)
			p.command(0, 0, PageSize, 1, nil, 5)
			p.command(3, 0, 0, 0, nil, 5)
			p.disconnect()
			if !cold.Quarantined() || calls.Load() != 3 {
				t.Fatalf("quarantine=%v attempts=%d", cold.Quarantined(), calls.Load())
			}
		})
	}
}
