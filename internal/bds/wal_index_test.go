package bds

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestWALIndexFootprint(t *testing.T) {
	if size := reflect.TypeFor[walPage]().Size(); size != 16 {
		t.Fatalf("walPage grew to %d bytes", size)
	}
	// Average over multiple live maps, excluding transient growth allocations.
	// The retained size depends on Go's allocator and the map load factor.
	const maps, pages = 16, 4096
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var live [maps]map[uint64]walPage
	for j := range live {
		live[j] = make(map[uint64]walPage)
		for i := range pages {
			live[j][uint64(i)] = walPage{frame: int64(i * (frameOverhead + PageSize)), count: 1}
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(live)
	t.Logf("walPage=16 B, %d live maps of %d entries: %.1f B/page including keys and map overhead (%s %s/%s)",
		maps, pages, float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(maps*pages), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func checkHotLimit(t *testing.T, v *Volume) {
	t.Helper()
	if n := v.cache.hot.Len() + v.cache.clean.Len(); n > v.opts.CachePages {
		t.Fatalf("%d resident pages exceed budget %d", n, v.opts.CachePages)
	}
}

func TestWALDirtyEvictionOrder(t *testing.T) {
	_, o, data := sealedPages(t, 8)
	o.CachePages = 2
	v := mount(t, o)
	checkData(t, v, data[:PageSize])
	write := func(p int) {
		t.Helper()
		page := data[p*PageSize : (p+1)*PageSize]
		page[0] ^= 1
		must(t, v.Write(t.Context(), uint64(p*PageSize), page, false))
		checkHotLimit(t, v)
	}
	write(2)
	write(3)
	if v.cache.clean.Len() != 0 || v.cache.hot.Len() != 2 {
		t.Fatal("dirty eviction before clean eviction")
	}
	var dst [1]byte
	must(t, v.Read(t.Context(), 2*PageSize, dst[:]))
	write(4)
	if v.cache.hot.byPage[3] != nil || v.cache.hot.byPage[2] == nil || len(v.dirty) != 3 {
		t.Fatal("did not evict the least recently used dirty value")
	}
	patch := []byte("evicted")
	must(t, v.Write(t.Context(), 3*PageSize+37, patch, true))
	copy(data[3*PageSize+37:], patch)
	checkData(t, v, data)
	checkHotLimit(t, v)
}

// The parent regenerates the same oracle without consulting any local
// volume state. Writes deliberately touch every page before overwriting,
// including partial writes that straddle a frame boundary.
func pressureImage(t *testing.T, v *Volume) []byte {
	t.Helper()
	const pages = 4096
	want := pagePattern(pages)
	rng := rand.New(rand.NewSource(71))
	for j, p := range rng.Perm(pages) {
		if v != nil {
			must(t, v.Write(t.Context(), uint64(p*PageSize), want[p*PageSize:(p+1)*PageSize], j%1024 == 1023))
			checkHotLimit(t, v)
			if j%512 == 511 {
				must(t, v.Flush())
			}
		}
	}
	for i := range 192 {
		start := rng.Intn(pages-1) * PageSize
		if i%4 == 0 {
			n := PageSize
			if i%8 == 0 {
				start += PageSize - 9
				n = 55
			}
			if v != nil {
				must(t, v.Trim(t.Context(), uint64(start), uint64(n), i%64 == 0))
			}
			clear(want[start : start+n])
		} else {
			start += rng.Intn(PageSize)
			patch := make([]byte, 1+rng.Intn(PageSize))
			rng.Read(patch)
			if v != nil {
				must(t, v.Write(t.Context(), uint64(start), patch, false))
			}
			copy(want[start:], patch)
		}
	}
	return want
}

func verifyPressure(t *testing.T, v *Volume, want []byte) {
	t.Helper()
	rng := rand.New(rand.NewSource(85))
	var page [PageSize]byte
	for range 256 {
		off := rng.Intn(len(want) - PageSize)
		must(t, v.Read(t.Context(), uint64(off), page[:]))
		if !bytes.Equal(page[:], want[off:off+PageSize]) {
			t.Fatal("random read mismatch", off)
		}
		checkHotLimit(t, v)
	}
	checkData(t, v, want)
	checkHotLimit(t, v)
}

func TestWALPressureProcessKill(t *testing.T) {
	const key = "HBX_BDS_WAL_PRESSURE_DIR"
	dir := os.Getenv(key)
	child := dir != ""
	if !child {
		dir = t.TempDir()
	}
	backend, err := NewDirectoryBackend(filepath.Join(dir, "objects"))
	must(t, err)
	local := filepath.Join(dir, "wal")
	must(t, os.MkdirAll(local, 0700))
	o := Options{Backend: backend, Directory: local, VolumeID: "pressure", WriterEpoch: 1, Size: 16 << 20,
		CachePages: 64, Create: child, AutoSeal: !child}
	if child {
		v := mount(t, o)
		want := pressureImage(t, v)
		must(t, v.Flush())
		verifyPressure(t, v, want)
		if len(v.dirty) != 4096 || v.cache.hot.Len() != 64 {
			t.Fatal("missing dirty positions or hot pages")
		}
		fmt.Println("verified")
		_, _ = io.Copy(io.Discard, os.Stdin) // parent kills us without Close
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWALPressureProcessKill$", "-test.parallel=2")
	cmd.Env = append(os.Environ(), key+"="+dir)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	must(t, err)
	defer in.Close()
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	line, err := bufio.NewReader(out).ReadString('\n')
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	if err != nil || line != "verified\n" || killErr != nil || waitErr == nil || ctx.Err() != nil {
		t.Fatalf("unexpected child result %q, read=%v kill=%v wait=%v", line, err, killErr, waitErr)
	}
	want := pressureImage(t, nil)
	v := mount(t, o)
	if len(v.dirty) != 4096 || v.log.seq != 4096+192 || v.log.state.Stable != v.log.seq {
		t.Fatal("missing recovered offsets or durable frames")
	}
	verifyPressure(t, v, want)
	t.Logf("online and after process kill: %d dirty positions, %d hot pages, %d frames, %d WAL bytes", len(v.dirty), v.cache.hot.Len(), v.log.seq, v.log.end)
	old := filepath.Join(local, v.log.state.name())
	// The first post-recovery mutation must checkpoint the entire oversized
	// overlay, then read back both edges from the newly published root.
	patch := []byte("post-recovery")
	must(t, v.Write(t.Context(), PageSize-3, patch, true))
	copy(want[PageSize-3:], patch)
	if v.index.Header.Count != 4096 || len(v.dirty) != 2 || v.log.end != 2*PageSize+frameOverhead {
		t.Fatal("wrong AutoSeal cut or suffix")
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old generation still present", err)
	}
	seal(t, v)
	if len(v.dirty) != 0 || v.log.end != 0 || v.cache.hot.Len() != 0 {
		t.Fatal("seal retained dirty values or positions")
	}
	entries, err := os.ReadDir(local)
	must(t, err)
	if len(entries) != 2 {
		t.Fatal("unexpected checkpoint artifacts")
	}
	must(t, v.Close())
	o.Directory, o.WriterEpoch = t.TempDir(), 2
	cold := mount(t, o)
	verifyPressure(t, cold, want)
	t.Log("16 MiB matched after AutoSeal, explicit Seal and new-epoch cold reopen")
}

func TestWALOffsetCorruption(t *testing.T) {
	for _, mode := range []string{"header", "page", "trailer", "short", "hole", "partial-write", "partial-trim", "seal", "auto", "compact"} {
		t.Run(mode, func(t *testing.T) {
			b := NewMemoryBackend()
			o := options(t, b, 1)
			o.CachePages, o.AutoSeal = 1, mode == "auto"
			v := mount(t, o)
			data := pagePattern(3)
			if mode == "hole" {
				clear(data[PageSize : 2*PageSize])
			}
			must(t, v.Write(t.Context(), 0, data, true))
			target := uint64(1)
			if mode == "seal" {
				target = 2 // even a resident dirty value must be checked on seal
			} else if v.cache.hot.byPage[target] != nil {
				t.Fatal("target should be evicted")
			}
			if mode == "short" {
				must(t, v.log.file.Truncate(frameHeader+PageSize+31))
			} else {
				pos := int64(frameHeader + target*PageSize + 11)
				switch mode {
				case "header":
					pos = 28
				case "trailer":
					pos = v.log.end - 3
				}
				var one [1]byte
				_, err := v.log.file.ReadAt(one[:], pos)
				must(t, err)
				one[0] ^= 1
				_, err = v.log.file.WriteAt(one[:], pos)
				must(t, err)
			}
			var err error
			switch mode {
			case "seal":
				_, err = v.Seal(t.Context())
			case "compact":
				_, err = v.Compact(t.Context())
			default:
				p := connect(t, v)
				switch mode {
				case "partial-write":
					p.command(cmdWrite, 0, PageSize+3, 1, []byte{13}, nbdEIO)
				case "partial-trim":
					p.command(cmdTrim, 0, PageSize+3, 1, nil, nbdEIO)
				case "auto":
					p.command(cmdWrite, 0, 3*PageSize, PageSize, data[:PageSize], nbdEIO)
				default:
					p.command(cmdRead, 0, PageSize, PageSize, nil, nbdEIO)
				}
				p.disconnect()
				err = v.Flush()
			}
			if err == nil || !v.Quarantined() || v.log.seq != 1 || len(v.dirty) != 3 || v.root != (Digest{}) {
				t.Fatalf("accepted damaged WAL or lost evidence: %v", err)
			}
			m, err := b.Current(t.Context(), o.VolumeID)
			must(t, err)
			if m.Root != (Digest{}) {
				t.Fatal("published damaged WAL")
			}
		})
	}
}

func TestWALAutoSealOversizedFrames(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	o.Size, o.CachePages, o.AutoSeal = 16<<20, 64, true
	const chunk = 1 << 20
	o.MaxWALBytes = chunk + frameOverhead
	v := mount(t, o)
	data := pagePattern(int(o.Size / PageSize))
	for off := 0; off < len(data); off += chunk {
		must(t, v.Write(t.Context(), uint64(off), data[off:off+chunk], false))
		if len(v.dirty) != chunk/PageSize || v.log.end != o.MaxWALBytes || v.index.Header.Seq != uint64(off/chunk) {
			t.Fatal("large request skipped checkpoint", off)
		}
		checkHotLimit(t, v)
	}
	checkData(t, v, data)
	_, err := v.SealAndClose(t.Context())
	must(t, err)
	o.Directory, o.Create, o.WriterEpoch = t.TempDir(), false, 2
	checkData(t, mount(t, o), data)
}
