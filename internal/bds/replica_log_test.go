package bds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplicaAuthenticationAndBounds(t *testing.T) {
	f := receiver(t, "", nil)
	ctx := t.Context()
	for _, url := range []string{"http://example.invalid", "http://localhost", "https://user@example.invalid", "https://peer.invalid/path", "https://peer.invalid?bad=1", "file:///tmp"} {
		if _, err := NewReplicaClient(ReplicaConfig{URL: url, Token: replicaTestToken}); err == nil {
			t.Fatal("unsafe destination", url)
		}
	}
	for _, op := range []string{"probe", "append", "read", "trim", "fence"} {
		req := httptest.NewRequest("POST", replicaPath+op, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		for _, auth := range []string{"", "Bearer wrong"} {
			req.Header.Set("Authorization", auth)
			resp := httptest.NewRecorder()
			f.store.ServeHTTP(resp, req)
			if resp.Code != 401 || resp.Body.Len() != 0 {
				t.Fatal(op, resp.Code)
			}
		}
		req.Header.Set("Authorization", "Bearer "+replicaTestToken)
		for _, length := range []int64{-1, 1, replicaMaxBody + 4096} {
			req.ContentLength = length
			resp := httptest.NewRecorder()
			f.store.ServeHTTP(resp, req)
			if resp.Code != 400 {
				t.Fatal(op, length, resp.Code)
			}
		}
		req.RemoteAddr = "192.0.2.10:4111"
		resp := httptest.NewRecorder()
		f.store.ServeHTTP(resp, req)
		if resp.Code != 401 {
			t.Fatal("non-loopback plaintext allowed")
		}
	}
	server := httptest.NewTLSServer(f.store)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	peer, err := NewReplicaClient(ReplicaConfig{URL: server.URL, RootCAs: roots, Token: replicaTestToken, MaxReplicaRTT: time.Second})
	must(t, err)
	defer peer.CloseIdleConnections()
	id, err := peer.Probe(ctx)
	must(t, err)
	if id != f.store.id {
		t.Fatal("wrong identity")
	}
	denied, err := NewReplicaClient(ReplicaConfig{URL: server.URL, RootCAs: roots, Token: "not-the-configured-token"})
	must(t, err)
	defer denied.CloseIdleConnections()
	o := f.options(t, NewMemoryBackend())
	o.Replica = denied
	refuse(t, o)
	o.Replica = peer
	v := mount(t, o)
	must(t, v.Write(ctx, 0, []byte("tls"), true))
	for path, mode := range map[string]os.FileMode{f.dir: 0700, filepath.Join(f.dir, "identity"): 0600, filepath.Join(f.dir, objectName(volumeKey(o.VolumeID))): 0700, f.chunks(t, o)[0]: 0600} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("unsafe mode", path, err)
		}
	}
	link := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(f.dir, link))
	for _, dir := range []string{link, f.dir} {
		if other, err := OpenReplicaServer(ReplicaServerOptions{Directory: dir, Token: replicaTestToken}); err == nil {
			other.Close()
			t.Fatal("symlink or shared ownership admitted")
		}
	}
}

func TestReplicaRetryAndEpochFence(t *testing.T) {
	ctx := t.Context()
	f := receiver(t, "", nil)
	o := f.options(t, NewMemoryBackend())
	o.Fence = NewLeaseFence(1, time.Minute)
	v := mount(t, o)
	want := pagePattern(1)
	must(t, v.Write(ctx, 0, want, true))
	h := f.head(t, o)
	path := f.chunks(t, o)[0]
	data := readFile(t, path)
	q := v.replica.request
	q.Op, q.Start, q.End = opAppend, h.Base, h.Tip
	for range 2 {
		reply, _, err := f.client.call(ctx, q, data)
		must(t, err)
		if reply.Tip != q.End || !bytes.Equal(data, readFile(t, path)) {
			t.Fatal("duplicate append advanced log")
		}
	}
	reject := func(req replicaRequest, body []byte) {
		t.Helper()
		if _, _, err := f.client.call(ctx, req, body); err == nil {
			t.Fatal("invalid append admitted")
		}
		if f.head(t, o) != h || !bytes.Equal(data, readFile(t, path)) {
			t.Fatal("rejection mutated committed prefix")
		}
	}
	other := q
	other.Epoch++
	reject(other, data) // an append cannot promote its own epoch
	other = q
	other.Size += PageSize
	reject(other, data)
	other = q
	other.ID[0] ^= 1
	reject(other, data)
	other = q
	other.Start = replicaPoint{Seq: 2, Chain: h.Tip.Chain}
	other.End = other.Start
	reject(other, nil)
	cursor := replicaCursor(q, 1, h.Base, 0)
	fork := cursor.encodeReplica(nil, walFrame{first: 1, data: want})
	other = q
	other.End = cursor.point()
	reject(other, fork) // fully valid, but different at the same sequence
	more := cursor.encodeReplica(fork, walFrame{first: 2, data: want})
	other.End = cursor.point()
	reject(other, more)
	for _, off := range []int{0, 4, 24, frameHeader + 1, len(data) - 6, len(data) - 1} {
		corrupt := bytes.Clone(data)
		corrupt[off] ^= 1
		reject(q, corrupt)
	}
	o.Directory, o.Create, o.WriterEpoch, o.Fence = t.TempDir(), false, 2, nil
	two := mount(t, o)
	checkData(t, two, want)
	if _, _, err := f.client.call(ctx, q, data); !errors.Is(err, ErrFenced) {
		t.Fatal("late packet was not fenced", err)
	}
	if err := v.Flush(); !errors.Is(err, ErrFenced) || !v.Quarantined() {
		t.Fatal("old idle barrier survived", err)
	}
	if err := v.Write(ctx, 0, []byte{99}, false); !errors.Is(err, ErrFenced) {
		t.Fatal("old writer was not isolated", err)
	}
	must(t, two.Flush())
	if f.head(t, o).Epoch != 2 {
		t.Fatal("epoch rollback")
	}
}

func TestReplicaDamagedTail(t *testing.T) {
	for _, damage := range []string{"missing-head", "missing-file", "truncated", "missing-frame", "gap", "payload", "crc", "chain", "head", "symlink", "source-hash"} {
		t.Run(damage, func(t *testing.T) {
			f := receiver(t, "", nil)
			o := f.options(t, NewMemoryBackend())
			v := mount(t, o)
			for i := range 3 {
				must(t, v.Write(t.Context(), uint64(i)*PageSize, []byte{byte(i + 1)}, false))
			}
			must(t, v.Flush())
			o = loseHost(t, v, o)
			file := f.chunks(t, o)[0]
			head := filepath.Join(filepath.Dir(file), "head")
			data := readFile(t, file)
			n := PageSize + frameOverhead + 4
			switch damage {
			case "missing-head":
				must(t, os.Remove(head))
			case "missing-file":
				must(t, os.Remove(file))
			case "truncated":
				must(t, os.Truncate(file, int64(len(data)-1)))
			case "missing-frame":
				must(t, os.Truncate(file, int64(len(data)-n)))
			case "symlink":
				dest := filepath.Join(t.TempDir(), "outside")
				must(t, os.Rename(file, dest))
				must(t, os.Symlink(dest, file))
			case "head":
				b := readFile(t, head)
				b[8] ^= 1
				must(t, os.WriteFile(head, b, 0600))
			case "source-hash":
				h := f.head(t, o)
				h.Tip.Chain[2] ^= 1
				must(t, os.WriteFile(head, checkedRecord(h), 0600))
			default:
				switch damage {
				case "gap":
					data = append(data[:n], data[2*n:]...)
				case "payload":
					data[n+frameHeader+90] ^= 1
				case "crc":
					data[2*n-1] ^= 1
				case "chain":
					data[n-10] ^= 1
				}
				must(t, os.WriteFile(file, data, 0600))
			}
			if got, err := Open(t.Context(), o); err == nil || !errors.Is(err, ErrCorrupt) {
				if got != nil {
					got.Close()
				}
				t.Fatal("damaged tail was not rejected", err)
			}
		})
	}
}

func TestReplicaRuntimeFailure(t *testing.T) {
	for _, mode := range []string{"disconnect", "timeout", "lost-ack", "bad-ack", "denied"} {
		t.Run(mode, func(t *testing.T) {
			var fail atomic.Bool
			f := receiver(t, "", func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != replicaPath+"append" || !fail.Load() {
						next.ServeHTTP(w, r)
						return
					}
					switch mode {
					case "timeout":
						_, _ = io.Copy(io.Discard, r.Body)
						<-r.Context().Done()
					case "bad-ack", "lost-ack":
						resp := httptest.NewRecorder()
						next.ServeHTTP(resp, r)
						if resp.Code != 200 {
							t.Error("append failed", resp.Code)
						}
						if mode == "lost-ack" {
							w.WriteHeader(503)
							return
						}
						body := resp.Body.Bytes()
						body[len(body)-1] ^= 1
						_, _ = w.Write(body)
					default:
						w.WriteHeader(401)
					}
				})
			})
			o := f.options(t, NewMemoryBackend())
			v := mount(t, o)
			must(t, v.Write(t.Context(), 0, []byte("first"), true))
			if mode == "disconnect" {
				f.server.Close()
			}
			if mode == "timeout" {
				f.client.client.Timeout = 80 * time.Millisecond
			}
			fail.Store(true)
			req := request{Command: cmdWrite, Flags: flagFUA, Length: 6}
			if _, code := v.execute(t.Context(), req, []byte("second")); code != nbdEIO {
				t.Fatal("false FUA ack", code)
			}
			if _, code := v.execute(t.Context(), request{Command: cmdFlush}, nil); code != nbdEIO || !v.Quarantined() {
				t.Fatal("false FLUSH ack", code)
			}
			if mode == "bad-ack" || mode == "lost-ack" {
				fail.Store(false)
				checkData(t, mount(t, loseHost(t, v, o)), []byte("second"))
			}
		})
	}
}

func TestReplicaPublicationIsolation(t *testing.T) {
	for _, mode := range []string{"wal", "seal"} {
		t.Run(mode, func(t *testing.T) {
			f := receiver(t, "", nil)
			b := &shippingStore{ReferenceBackend: NewMemoryBackend()}
			o := f.options(t, b)
			v := mount(t, o)
			ctx := t.Context()
			must(t, v.Write(ctx, 0, []byte("first"), true))
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			block := func() error { close(entered); <-release; return nil }
			if mode == "wal" {
				b.onPut = func(context.Context, Digest, []byte) error { return block() }
				b.lose.Store(true)
			} else {
				b.SetFaults(Faults{BeforeCAS: block})
			}
			done := make(chan error, 1)
			go func() {
				if mode == "wal" {
					_, _, err := v.uploadNext()
					done <- err
				} else {
					_, err := v.Seal(ctx)
					done <- err
				}
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("publication not started")
			}
			fua := make(chan error, 1)
			go func() { fua <- v.Write(ctx, 0, []byte("later"), true) }()
			select {
			case err := <-fua:
				must(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("FUA waited for remote object storage")
			}
			unblock()
			must(t, <-done)
			if h := f.head(t, o); h.Base.Seq != 1 || h.Tip.Seq != 2 {
				t.Fatal("trim raced new write", h)
			}
			b.SetFaults(Faults{})
			checkData(t, mount(t, loseHost(t, v, o)), []byte("later"))
		})
	}
}

func TestReplicaTrimFailure(t *testing.T) {
	for _, mode := range []string{"wal", "seal", "lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			var dropped atomic.Bool
			f := receiver(t, "", func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == replicaPath+"trim" && !dropped.Swap(true) {
						if mode == "lost-reply" {
							next.ServeHTTP(httptest.NewRecorder(), r)
						}
						w.WriteHeader(503)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			o := f.options(t, NewMemoryBackend())
			v := mount(t, o)
			data := pagePattern(4)
			must(t, v.Write(t.Context(), 0, data, true))
			var err error
			if mode == "wal" {
				_, _, err = v.uploadNext()
			} else {
				_, err = v.Seal(t.Context())
			}
			if err == nil || !dropped.Load() {
				t.Fatal("missing trim injection")
			}
			o.Create = false
			must(t, v.Close())
			v = mount(t, o)
			checkData(t, v, data)
			must(t, v.Write(t.Context(), 1, []byte("ok"), true))
			copy(data[1:], "ok")
			checkData(t, mount(t, loseHost(t, v, o)), data)
		})
	}
}

func TestReplicatedS3AndLegacyHeads(t *testing.T) {
	f := receiver(t, "", nil)
	b, _ := emulate(t)
	ctx := t.Context()
	o := f.options(t, b)
	v := mount(t, o)
	data := pagePattern(4)
	must(t, v.Write(ctx, 0, data, true))
	_, _, err := v.uploadNext()
	must(t, err)
	head, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if head.Recovery.Count != 1 || head.ReplicaID != f.store.id {
		t.Fatal("lost S3 pin")
	}
	if _, err = b.Claim(ctx, o.VolumeID, o.Size, 2, false); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy claim consumed epoch", err)
	}
	if err = b.CompareAndSwapManifest(ctx, o.VolumeID, 1, Digest{}, sha256.Sum256(data)); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy CAS accepted", err)
	}
	must(t, v.Write(ctx, 13, []byte("patch"), true))
	copy(data[13:], "patch")
	o = loseHost(t, v, o)
	v = mount(t, o)
	checkData(t, v, data)
	seal(t, v)
	must(t, v.Close())
	// Previously released P1 records must retain their exact binary layout.
	head.ReplicaID = Digest{}
	p1 := struct {
		ID                Digest
		Size, WriterEpoch uint64
		Root              Digest
		Recovery          RecoveryHead
	}{head.ID, head.Size, head.WriterEpoch, head.Root, head.Recovery}
	var got Manifest
	must(t, decodeManifest(checkedRecord(p1), &got))
	if got != head || !bytes.Equal(checkedRecord(p1), head.record()) {
		t.Fatal("P1 manifest changed")
	}
	s3 := s3Head{Manifest: head, Serial: 12}
	old := append(checkedRecord(p1)[:len(checkedRecord(p1))-sha256.Size], order.AppendUint64(nil, s3.Serial)...)
	old = append(old, s3.Sweeping)
	sum := sha256.Sum256(old)
	if !bytes.Equal(append(old, sum[:]...), s3.record()) {
		t.Fatal("P1 S3 head changed")
	}
}
