package bds

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const replicaTestToken = "test-only-private-replica-token"

type replicaFixture struct {
	dir                    string
	store                  *ReplicaServer
	server                 *httptest.Server
	client                 *ReplicaClient
	appends, reads, probes atomic.Int64
}

func receiver(t *testing.T, dir string, wrap func(http.Handler) http.Handler) *replicaFixture {
	t.Helper()
	return receiverWithLimit(t, dir, 0, wrap)
}

func receiverWithLimit(t *testing.T, dir string, limit int64, wrap func(http.Handler) http.Handler) *replicaFixture {
	t.Helper()
	if dir == "" {
		dir = filepath.Join(t.TempDir(), "receiver")
	}
	s, err := OpenReplicaServer(ReplicaServerOptions{Directory: dir, Token: replicaTestToken, MaxBytes: limit})
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	f := &replicaFixture{dir: dir, store: s}
	var h http.Handler = s
	if wrap != nil {
		h = wrap(h)
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case replicaPath + "append":
			f.appends.Add(1)
		case replicaPath + "read":
			f.reads.Add(1)
		case replicaPath + "probe":
			f.probes.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	f.client, err = NewReplicaClient(ReplicaConfig{URL: f.server.URL, Token: replicaTestToken, MaxReplicaRTT: time.Second})
	must(t, err)
	t.Cleanup(f.client.CloseIdleConnections)
	return f
}

func (f *replicaFixture) options(t *testing.T, b ObjectBackend) Options {
	t.Helper()
	o := options(t, b, 1)
	o.Durability, o.Replica = ReplicatedWAL, f.client
	o.MicroSegmentInterval = new(time.Duration)
	o.CachePages = 3
	return o
}

func (f *replicaFixture) head(t *testing.T, o Options) replicaHead {
	t.Helper()
	var h replicaHead
	must(t, decodeRecord(readFile(t, filepath.Join(f.dir, objectName(volumeKey(o.VolumeID)), "head")), &h))
	return h
}

func (f *replicaFixture) chunks(t *testing.T, o Options) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(f.dir, objectName(volumeKey(o.VolumeID)), "*.wal"))
	must(t, err)
	return paths
}

func loseHost(t *testing.T, v *Volume, o Options) Options {
	t.Helper()
	// Close performs no barrier or publication. No file, including the
	// witness, survives into the new node's independent directory.
	must(t, v.Close())
	must(t, os.RemoveAll(o.Directory))
	if _, err := os.Stat(o.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	o.Directory, o.Create, o.WriterEpoch = t.TempDir(), false, o.WriterEpoch+1
	return o
}

func TestReplicatedHostLoss(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	f := receiver(t, "", nil)
	o := f.options(t, b)
	o.Size = 1536 * PageSize
	v := mount(t, o)
	want := pagePattern(int(o.Size) / PageSize)
	must(t, v.Write(ctx, 0, want, false)) // spans chunks and multiple read RPCs
	rng := rand.New(rand.NewSource(867))
	for round := range 6 {
		for j := range 128 {
			n := 1 + rng.Intn(3*PageSize)
			offset := rng.Intn(len(want) - n)
			dst := want[offset : offset+n]
			if j%5 == 0 {
				must(t, v.Trim(ctx, uint64(offset), uint64(n), false))
				clear(dst)
			} else {
				rng.Read(dst)
				must(t, v.Write(ctx, uint64(offset), dst, false))
			}
		}
		must(t, v.Flush())
		if round == 5 {
			o = loseHost(t, v, o)
		}
	}
	m, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	if m.Root != (Digest{}) || m.Recovery.Count != 0 || f.head(t, o).Tip.Seq != 769 || f.appends.Load() != 7 {
		t.Fatal("unexpected durable cuts", m.Root, m.Recovery.Count, f.head(t, o).Tip, f.appends.Load())
	}
	// A restarted receiver must recover its identity, epoch and durable tail.
	f.server.Close()
	must(t, f.store.Close())
	second := receiver(t, f.dir, nil)
	o.Replica = second.client
	recovered := mount(t, o)
	checkData(t, recovered, want)
	if second.reads.Load() < 2 {
		t.Fatal("expected bounded transfers")
	}
	t.Logf("host loss: 769 mutations, 6 FLUSH, %d append requests, %d bytes verified, %d recovery windows, no published objects", f.appends.Load(), len(want), second.reads.Load())
}

func TestReplicatedSuccessiveTakeovers(t *testing.T) {
	for _, step := range []string{"open", "unflushed", "flush", "write-fua", "trim-fua"} {
		t.Run(step, func(t *testing.T) {
			ctx := t.Context()
			f := receiver(t, "", nil)
			o := f.options(t, NewMemoryBackend())
			one := mount(t, o)
			want := pagePattern(16)
			must(t, one.Write(ctx, 0, want, false))
			must(t, one.Trim(ctx, PageSize, PageSize, false))
			clear(want[PageSize : 2*PageSize])
			must(t, one.Flush())
			o = loseHost(t, one, o)
			two := mount(t, o)
			checkData(t, two, want)
			switch step {
			case "unflushed", "flush", "write-fua":
				must(t, two.Write(ctx, 19, []byte("second"), step == "write-fua"))
				if step == "flush" {
					must(t, two.Flush())
				}
				if step != "unflushed" {
					copy(want[19:], "second")
				}
			case "trim-fua":
				must(t, two.Trim(ctx, 302, 7000, true))
				clear(want[302:7302])
			}
			o = loseHost(t, two, o)
			three := mount(t, o)
			checkData(t, three, want)
			if three.root != (Digest{}) || three.shipping.head.Count != 0 {
				t.Fatal("S3 publication masked missing replica data")
			}
			must(t, three.Flush())
			seal(t, three)
			if h := f.head(t, o); h.Tip != h.Base || h.Epoch != 3 || len(f.chunks(t, o)) != 0 {
				t.Fatal("tail survived seal", h)
			}
			checkData(t, mount(t, loseHost(t, three, o)), want)
		})
	}
}

func TestReplicatedThreeLayerRecovery(t *testing.T) {
	ctx := t.Context()
	f := receiver(t, "", nil)
	b := NewMemoryBackend()
	o := f.options(t, b)
	o.Size = 8 << 20
	v := mount(t, o)
	want := make([]byte, o.Size)
	copy(want, pagePattern(4))
	must(t, v.Write(ctx, 0, want[:4*PageSize], true))
	root := seal(t, v)
	if len(f.chunks(t, o)) != 0 {
		t.Fatal("root did not retire the prefix")
	}
	// Use one fragmented recovery record and a separate unshipped suffix.
	copy(want[4*PageSize:], pagePattern(1300))
	must(t, v.Write(ctx, 4*PageSize, want[4*PageSize:1304*PageSize], false))
	must(t, v.Trim(ctx, 4090, 70, true))
	clear(want[4090:4160])
	before := len(f.chunks(t, o))
	more, merge, err := v.uploadNext()
	must(t, err)
	m, err := b.Current(ctx, o.VolumeID)
	must(t, err)
	h := f.head(t, o)
	if !more || merge || m.Root != root || m.Recovery.Count < 2 || m.Recovery.LastSeq != 2 || h.Base.Seq != 2 ||
		h.Tip.Seq != 3 || len(f.chunks(t, o)) >= before {
		t.Fatal("missing partial trim", more, merge, h)
	}
	o = loseHost(t, v, o)
	for epoch := 2; epoch <= 3; epoch++ {
		v = mount(t, o)
		checkData(t, v, want)
		must(t, v.Write(ctx, 27, []byte{byte(epoch)}, true))
		want[27] = byte(epoch)
		must(t, v.Close())
		// A same-epoch reopen must match both translated prefixes and
		// locate the new append position after the replica tail.
		v = mount(t, o)
		checkData(t, v, want)
		if epoch == 2 {
			o = loseHost(t, v, o)
		}
	}
	seal(t, v)
	if len(f.chunks(t, o)) != 0 || v.shipping.head.Count != 0 {
		t.Fatal("failed to retire both suffixes")
	}
	must(t, v.Write(ctx, 0, []byte("after"), true))
	copy(want, "after")
	checkData(t, mount(t, loseHost(t, v, o)), want)
	t.Logf("three layers: inline root seq 1, %d recovery objects through seq 2, replica seq 3+, chunks %d -> 1 -> 0", m.Recovery.Count, before)
}

func TestReplicatedGroupCommit(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := sync.OnceFunc(func() { close(release) })
	f := receiver(t, "", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == replicaPath+"append" {
				once.Do(func() {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
					}
				})
			}
			next.ServeHTTP(w, r)
		})
	})
	defer unblock()
	ctx := t.Context()
	o := f.options(t, NewMemoryBackend())
	v := mount(t, o)
	for i := range 64 {
		must(t, v.Write(ctx, uint64(i%16)*PageSize, []byte{byte(i)}, false))
	}
	if f.appends.Load() != 0 {
		t.Fatal("ordinary write sent an append")
	}
	const n = 24
	done := make(chan error, n)
	for range n {
		go func() { done <- v.Flush() }()
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no append")
	}
	// Ensure the other flushes enter the blocked round, without letting
	// a late writer hold the admission lock across the network.
	time.Sleep(25 * time.Millisecond)
	writeDone := make(chan error, 1)
	go func() { writeDone <- v.Write(ctx, 0, []byte("new"), false) }()
	select {
	case err := <-writeDone:
		must(t, err)
	case <-time.After(time.Second):
		t.Fatal("write blocked behind replica")
	}
	select {
	case <-done:
		t.Fatal("acknowledged before fsync")
	default:
	}
	unblock()
	for range n {
		must(t, <-done)
	}
	if f.appends.Load() != 1 || f.head(t, o).Tip.Seq != 64 {
		t.Fatal("duplicate or stale barriers", f.appends.Load(), f.head(t, o))
	}
	must(t, v.Flush())
	if f.appends.Load() != 2 || f.head(t, o).Tip.Seq != 65 {
		t.Fatal("later barrier lost")
	}
	t.Log("64 writes, 24 overlapping barriers, one replica append. The next flush included the concurrent write")
}

func TestReplicatedAdmission(t *testing.T) {
	f := receiver(t, "", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == replicaPath+"probe" {
				time.Sleep(15 * time.Millisecond)
			}
			next.ServeHTTP(w, r)
		})
	})
	b := NewMemoryBackend()
	o := f.options(t, b)
	o.Replica = nil
	refuse(t, o)
	slow, err := NewReplicaClient(ReplicaConfig{URL: f.server.URL, Token: replicaTestToken})
	must(t, err)
	defer slow.CloseIdleConnections()
	o.Replica = slow
	if _, err = Open(t.Context(), o); err == nil || !strings.Contains(err.Error(), "RTT") || !strings.Contains(err.Error(), "2ms") {
		t.Fatal("default admission did not report RTT", err)
	}
	t.Logf("injected 15 ms: %v", err)
	if _, err = b.Current(t.Context(), o.VolumeID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("slow admission advanced head", err)
	}
	before := f.probes.Load()
	o.Durability = ""
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, []byte("local"), true))
	must(t, v.Flush())
	if f.probes.Load() != before || f.appends.Load() != 0 {
		t.Fatal("local mode contacted a receiver")
	}
	o.Durability = DurabilityMode("unknown")
	refuse(t, o)
	o = f.options(t, b)
	o.VolumeID = "replicated"
	v = mount(t, o)
	o = loseHost(t, v, o)
	o.Durability = LocalWAL
	refuse(t, o)
	o.Durability = ReplicatedWAL
	o.Replica = receiver(t, "", nil).client
	refuse(t, o)
	current, err := b.Current(t.Context(), o.VolumeID)
	must(t, err)
	if current.WriterEpoch != 1 {
		t.Fatal("wrong endpoint or downgrade consumed the grant")
	}
}

func TestReplicatedCancellation(t *testing.T) {
	for _, graceful := range []bool{false, true} {
		t.Run(fmt.Sprint("graceful=", graceful), func(t *testing.T) {
			entered := make(chan struct{})
			var once sync.Once
			f := receiver(t, "", func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == replicaPath+"append" {
						_, _ = io.Copy(io.Discard, r.Body)
						once.Do(func() { close(entered) })
						<-r.Context().Done()
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			v := mount(t, f.options(t, NewMemoryBackend()))
			must(t, v.Write(t.Context(), 0, []byte{1}, false))
			done := make(chan error, 1)
			go func() { done <- v.Flush() }()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("append not started")
			}
			start := time.Now()
			if graceful {
				ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
				defer cancel()
				if _, err := v.SealAndClose(ctx); err == nil {
					t.Fatal("acknowledged blocked replica")
				}
			} else {
				must(t, v.Close())
			}
			if err := <-done; err == nil {
				t.Fatal("false success")
			}
			if d := time.Since(start); d >= 250*time.Millisecond {
				t.Fatalf("cancellation took %v", d)
			} else {
				t.Log("interrupted after", d)
			}
		})
	}
}

func TestReplicatedProcessDeath(t *testing.T) {
	const mark = "HBX_TEST_BDS_REPLICA_CHILD"
	if workspace := os.Getenv(mark); workspace != "" {
		objects, err := NewDirectoryBackend(filepath.Join(workspace, "objects"))
		must(t, err)
		peer, err := NewReplicaClient(ReplicaConfig{URL: os.Getenv(mark + "_URL"), Token: replicaTestToken, MaxReplicaRTT: time.Second})
		must(t, err)
		v, err := Open(t.Context(), Options{VolumeID: "kill", Directory: filepath.Join(workspace, "wal"), Backend: objects, Create: true,
			Size: 1 << 20, WriterEpoch: 1, Durability: ReplicatedWAL, Replica: peer, MicroSegmentInterval: new(time.Duration)})
		must(t, err)
		must(t, v.Write(t.Context(), 0, pagePattern(256), false))
		must(t, v.Trim(t.Context(), 57, PageSize*2, false))
		must(t, v.Write(t.Context(), PageSize-2, []byte("across"), false))
		must(t, v.Flush())
		fmt.Println("durable")
		_, _ = io.Copy(io.Discard, os.Stdin) // parent kills us without a Close or deferred cleanup
		return
	}
	f := receiver(t, "", nil)
	workspace := t.TempDir()
	must(t, os.Mkdir(filepath.Join(workspace, "wal"), 0700))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplicatedProcessDeath$", "-test.parallel=2")
	cmd.Env = append(os.Environ(), mark+"="+workspace, mark+"_URL="+f.server.URL)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	hold, err := cmd.StdinPipe()
	must(t, err)
	defer hold.Close()
	must(t, cmd.Start())
	reader := bufio.NewReader(stdout)
	line, e := reader.ReadString('\n')
	if e != nil || line != "durable\n" {
		hold.Close()
		rest, _ := io.ReadAll(io.LimitReader(reader, 8192))
		t.Fatal("child failed before FLUSH", line, string(rest), e, cmd.Wait())
	}
	killed := cmd.Process.Kill()
	exit := cmd.Wait()
	if killed != nil || exit == nil || ctx.Err() != nil {
		t.Fatal("child did not reach durable point", line, e, killed, exit)
	}
	must(t, os.RemoveAll(filepath.Join(workspace, "wal")))
	objects, err := NewDirectoryBackend(filepath.Join(workspace, "objects"))
	must(t, err)
	m, err := objects.Current(ctx, "kill")
	must(t, err)
	if m.Root != (Digest{}) || m.Recovery.Count != 0 {
		t.Fatal("unintended publication")
	}
	o := f.options(t, objects)
	o.VolumeID, o.Create, o.WriterEpoch, o.Size = "kill", false, 2, 1<<20
	want := pagePattern(256)
	clear(want[57 : 57+2*PageSize])
	copy(want[PageSize-2:], "across")
	checkData(t, mount(t, o), want)
	t.Log("writer killed immediately after FLUSH, 1 MiB verified on another epoch without a root or recovery objects")
}

func TestReplicatedAutoSealAndUpload(t *testing.T) {
	ctx := t.Context()
	f := receiver(t, "", nil)
	b := NewMemoryBackend()
	o := f.options(t, b)
	o.AutoSeal, o.CachePages = true, 4
	o.MicroSegmentInterval = new(20 * time.Millisecond)
	v := mount(t, o)
	data := pagePattern(8)
	must(t, v.Write(ctx, 0, data[:3*PageSize], true))
	until := time.Now().Add(5 * time.Second)
	for {
		m, err := b.Current(ctx, o.VolumeID)
		must(t, err)
		if m.Recovery.LastSeq == 1 && f.head(t, o).Base.Seq == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("background publication did not trim")
		}
		time.Sleep(5 * time.Millisecond)
	}
	must(t, v.Write(ctx, 3*PageSize, data[3*PageSize:], true))
	if v.index.Header.Seq != 1 || v.root == (Digest{}) {
		t.Fatal("AutoSeal missed the cut")
	}
	if _, err := v.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.chunks(t, o)) != 0 {
		t.Fatal("compact retained covered chunks")
	}
	checkData(t, mount(t, loseHost(t, v, o)), data)
}

// Die even earlier than a successful Open: the receiver has fenced E1,
// but E2 has yet to obtain the first byte of the tail.
func TestReplicatedInterruptedTakeover(t *testing.T) {
	var drop atomic.Bool
	f := receiver(t, "", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == replicaPath+"read" && drop.Swap(false) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	o := f.options(t, NewMemoryBackend())
	one := mount(t, o)
	want := pagePattern(16)
	must(t, one.Write(t.Context(), 0, want, true))
	_, _, err := one.uploadNext()
	must(t, err)
	must(t, one.Trim(t.Context(), 247, 2*PageSize, true))
	clear(want[247 : 247+2*PageSize])
	o = loseHost(t, one, o)
	drop.Store(true)
	refuse(t, o)
	h := f.head(t, o)
	if drop.Load() || h.Epoch != 2 || h.Base.Seq != 1 || h.Tip.Seq != 2 {
		t.Fatal("failed to reach first read after fence", h)
	}
	must(t, os.RemoveAll(o.Directory))
	o.Directory, o.WriterEpoch = t.TempDir(), 3
	checkData(t, mount(t, o), want)
}

func TestReplicatedSimultaneousPublicationAndWrites(t *testing.T) {
	f := receiver(t, "", nil)
	b := NewMemoryBackend()
	o := f.options(t, b)
	o.Size = 64 * PageSize
	v := mount(t, o)
	ctx := t.Context()
	const writers = 4
	done := make(chan error, writers+2)
	start := make(chan struct{})
	want := make([]byte, o.Size)
	for i := range writers {
		go func() {
			<-start
			var err error
			for j := range 18 {
				off := i*16*PageSize + (j%7)*2*PageSize + 77
				data := want[off : off+PageSize+300]
				if j%4 == 0 {
					err = v.Trim(ctx, uint64(off), uint64(len(data)), j%3 == 0)
					clear(data)
				} else {
					for k := range data {
						data[k] = byte(11*i + j)
					}
					err = v.Write(ctx, uint64(off), data, j%3 == 0)
				}
				if err != nil {
					break
				}
			}
			done <- err
		}()
	}
	go func() {
		<-start
		var err error
		for range 8 {
			if err = v.Flush(); err != nil {
				break
			}
		}
		done <- err
	}()
	go func() {
		<-start
		var err error
		for range 5 {
			if _, _, err = v.uploadNext(); err != nil {
				break
			}
			if _, err = v.Seal(ctx); err != nil {
				break
			}
		}
		done <- err
	}()
	close(start)
	for range writers + 2 {
		must(t, <-done)
	}
	must(t, v.Flush())
	checkData(t, v, want)
	checkData(t, mount(t, loseHost(t, v, o)), want)
}

func TestReplicatedLostPublication(t *testing.T) {
	f := receiver(t, "", nil)
	b := NewMemoryBackend()
	o := f.options(t, b)
	v := mount(t, o)
	data := pagePattern(3)
	must(t, v.Write(t.Context(), 0, data, true))
	before := f.head(t, o)
	b.SetFaults(Faults{BeforeCAS: func() error { return errors.New("publication failed") }})
	if _, err := v.Seal(t.Context()); err == nil {
		t.Fatal("uncommitted seal succeeded")
	}
	if f.head(t, o) != before {
		t.Fatal("failed publication trimmed the tail")
	}
	b.SetFaults(Faults{})
	checkData(t, mount(t, loseHost(t, v, o)), data)
}

func TestReplicatedLocalSuffix(t *testing.T) {
	f := receiver(t, "", nil)
	o := f.options(t, NewMemoryBackend())
	v := mount(t, o)
	want := pagePattern(4)
	must(t, v.Write(t.Context(), 0, want, true))
	_, _, err := v.uploadNext()
	must(t, err)
	must(t, v.Trim(t.Context(), 443, PageSize, true))
	clear(want[443 : 443+PageSize])
	must(t, v.Write(t.Context(), PageSize-4, []byte("pending data"), false))
	copy(want[PageSize-4:], "pending data")
	must(t, v.Close())
	o.Create = false
	v = mount(t, o)
	checkData(t, v, want)
	if h := f.head(t, o); h.Base.Seq != 1 || h.Tip.Seq != 2 || v.log.seq != 3 {
		t.Fatal("reopen advanced or dropped the local suffix", h)
	}
	must(t, v.Flush())
	if h := f.head(t, o); h.Base.Seq != 1 || h.Tip.Seq != 3 {
		t.Fatal("flush missed local suffix", h)
	}
	checkData(t, mount(t, loseHost(t, v, o)), want)
}

func TestReplicatedCapacity(t *testing.T) {
	const frame = PageSize + frameOverhead + 4
	f := receiverWithLimit(t, "", frame, nil)
	o := f.options(t, NewMemoryBackend())
	v := mount(t, o)
	want := pagePattern(1)
	must(t, v.Write(t.Context(), 0, want, true))
	before := f.head(t, o)
	if err := v.Trim(t.Context(), 0, PageSize, true); !errors.Is(err, ErrReplica) || !v.Quarantined() {
		t.Fatal("capacity exhaustion acknowledged", err)
	}
	if before.End-before.Start != frame || f.head(t, o) != before || len(readFile(t, f.chunks(t, o)[0])) != frame {
		t.Fatal("rejected frame modified replica")
	}
	o = loseHost(t, v, o)
	v = mount(t, o)
	checkData(t, v, want)
	// A covering publication frees the full budget for new frames.
	seal(t, v)
	if len(f.chunks(t, o)) != 0 {
		t.Fatal("covered chunk was not retired")
	}
	must(t, v.Trim(t.Context(), 0, PageSize, true))
	clear(want)
	checkData(t, mount(t, loseHost(t, v, o)), want)
}
