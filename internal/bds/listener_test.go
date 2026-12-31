package bds

import (
	"bytes"
	"io"
	"net"
	"regexp"
	"testing"
	"time"
)

func listenerPeer(t *testing.T, l *Listener) *peer {
	t.Helper()
	c, err := net.DialTimeout("tcp4", l.ln.Addr().String(), time.Second)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	must(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	p := &peer{t: t, Conn: c}
	if string(p.read(18)) != "NBDMAGICIHAVEOPT\x00\x03" {
		t.Fatal("greeting")
	}
	p.send(uint32(3))
	return p
}

func exportInfo(token string) []byte {
	payload := order.AppendUint32(nil, uint32(len(token)))
	return append(append(payload, token...), 0, 1, 0, 3)
}

func requireClosed(t *testing.T, p *peer) {
	t.Helper()
	_, err := p.Read(make([]byte, 1))
	if err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestManagedNBD(t *testing.T) {
	opts := options(t, NewMemoryBackend(), 1)
	opts.Fence = NewLeaseFence(1, time.Minute)
	v := mount(t, opts)
	l, err := v.ListenNBD(t.Context())
	must(t, err)
	defer l.Close()
	if !regexp.MustCompile(`^nbd://127[.]0[.]0[.]1:[0-9]+/[a-f0-9]{32}$`).MatchString(l.URL()) {
		t.Fatal("invalid URL")
	}
	if _, err = v.ListenNBD(t.Context()); err == nil {
		t.Fatal("second listener")
	}
	first := listenerPeer(t, l)
	first.option(optName, []byte(l.token))
	first.read(10)
	for _, bad := range []string{"", "disk", l.token + "0", string(bytes.Repeat([]byte{'z'}, 32))} {
		for _, op := range []uint32{optName, optInfo, optGo} {
			p := listenerPeer(t, l)
			if op == optName {
				p.option(op, []byte(bad))
			} else {
				p.option(op, exportInfo(bad))
				p.reply(op, repUnknown, 0)
			}
			requireClosed(t, p)
		}
	}
	p := listenerPeer(t, l)
	p.option(3, nil)
	p.reply(3, repUnsupported, 0)
	checkInfo := func(op uint32) {
		p.option(op, exportInfo(l.token))
		export := p.reply(op, repInfo, 12)
		if order.Uint64(export[2:]) != opts.Size || order.Uint16(export[10:]) != 45 {
			t.Fatal("export flags")
		}
		sizes := p.reply(op, repInfo, 14)
		if order.Uint16(sizes) != 3 || order.Uint32(sizes[2:]) != 512 || order.Uint32(sizes[6:]) != 4096 || order.Uint32(sizes[10:]) != MaxRequest {
			t.Fatal("invalid block sizes")
		}
		p.reply(op, repAck, 0)
	}
	checkInfo(optInfo)
	data := bytes.Repeat([]byte{7}, 512)
	first.command(cmdWrite, flagFUA, 0, 512, data, 0)
	first.command(cmdFlush, 0, 0, 0, nil, 0)
	checkInfo(optGo)
	requireClosed(t, first)
	if !bytes.Equal(p.command(cmdRead, 0, 0, 512, nil, 0), data) {
		t.Fatal("write lost during reconnect")
	}
	p.command(cmdTrim, flagFUA, 0, 512, nil, 0)
	if !bytes.Equal(p.command(cmdRead, 0, 0, 512, nil, 0), make([]byte, 512)) {
		t.Fatal("trim")
	}
	q := listenerPeer(t, l)
	q.option(optAbort, nil)
	q.reply(optAbort, repAck, 0)
	requireClosed(t, q)
	_, err = v.SealAndClose(t.Context())
	must(t, err)
	requireClosed(t, p)
}

func TestManagedNBDDrain(t *testing.T) {
	opts := options(t, NewMemoryBackend(), 1)
	opts.Fence = NewLeaseFence(1, time.Minute)
	v := mount(t, opts)
	// Block inside the mutation lock, after admission and before append.
	// A cold read can be abandoned as soon as its last waiter cancels.
	entered, release := make(chan struct{}), make(chan struct{})
	check := v.log.check
	v.log.check = func() error {
		v.log.check = check
		close(entered)
		<-release
		return check()
	}
	l, err := v.ListenNBD(t.Context())
	must(t, err)
	defer l.Close()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	a := listenerPeer(t, l)
	a.option(optName, []byte(l.token))
	a.read(10)
	a.submit(cmdWrite, 0, 0, PageSize, bytes.Repeat([]byte{7}, PageSize))
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("write did not enter WAL")
	}
	b := listenerPeer(t, l)
	b.option(optName, []byte(l.token))
	requireClosed(t, a)
	// The new client has authenticated and evicted the old socket, but its
	// acknowledgement cannot pass a still-running operation in the old loop.
	must(t, b.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, e := b.Read(make([]byte, 1))
	if timeout, ok := e.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal("overlapping session", e)
	}
	close(release)
	released = true
	must(t, b.SetReadDeadline(time.Now().Add(3*time.Second)))
	b.read(10)
	b.command(cmdFlush, 0, 0, 0, nil, 0)
	if data := b.command(cmdRead, 0, 0, PageSize, nil, 0); !bytes.Equal(data, bytes.Repeat([]byte{7}, PageSize)) {
		t.Fatal("admitted write lost")
	}
	opts.Fence.Revoke()
	select {
	case <-l.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("lease loss did not drain")
	}
	requireClosed(t, b)
	if c, e := net.DialTimeout("tcp4", l.ln.Addr().String(), time.Second); e == nil {
		c.Close()
		t.Fatal("retired listener accepted")
	}
}

func TestManagedNBDRetirement(t *testing.T) {
	for _, mode := range []string{"successor", "close"} {
		t.Run(mode, func(t *testing.T) {
			opts := options(t, NewMemoryBackend(), 1)
			opts.Fence = NewLeaseFence(1, time.Minute)
			v := mount(t, opts)
			l, err := v.ListenNBD(t.Context())
			must(t, err)
			defer l.Close()
			if _, err = v.ListenNBD(t.Context()); err != ErrFenced {
				t.Fatal("second listener admitted")
			}
			live := listenerPeer(t, l)
			live.option(optName, []byte(l.token))
			live.read(10)
			pending := listenerPeer(t, l)
			pending.option(3, nil)
			pending.reply(3, repUnsupported, 0)
			if mode == "successor" {
				must(t, opts.Fence.Renew(2, time.Minute))
			} else {
				must(t, v.Close())
			}
			select {
			case <-l.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("listener failed to retire")
			}
			requireClosed(t, live)
			requireClosed(t, pending)
			if _, err = v.ListenNBD(t.Context()); err != ErrFenced {
				t.Fatal("retired listener reopened")
			}
		})
	}
}
