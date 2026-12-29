package sbd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func refuse(t *testing.T, o Options) {
	t.Helper()
	if v, err := Open(t.Context(), o); err == nil {
		v.Close()
		t.Fatal("accepted invalid mount")
	}
}

func checkData(t *testing.T, v *Volume, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	must(t, v.Read(t.Context(), 0, got))
	if !bytes.Equal(got, want) {
		t.Fatal("recovered data differs from witness")
	}
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	must(t, err)
	return b
}

func TestCrashRecovery(t *testing.T) {
	// Independent client-side oracle. Its sequence and bytes never come from
	// the WAL. Each iteration tries three different crash images.
	type confirmation struct {
		seq  uint64
		data []byte
	}
	for shard := range 4 {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewSource(int64(8271 + shard)))
			var confirmed []confirmation
			for round := range 50 {
				o := options(t, NewMemoryBackend(), 1)
				o.Size = 4 * PageSize
				v := mount(t, o)
				o.Create = false
				model := make([]byte, o.Size)
				var seq uint64
				write := func(fua bool) {
					n := 1 + r.Intn(PageSize+13)
					off := r.Intn(len(model) - n + 1)
					p := make([]byte, n)
					r.Read(p)
					must(t, v.Write(t.Context(), uint64(off), p, fua))
					seq++
					copy(model[off:], p)
					if fua {
						confirmed = append(confirmed, confirmation{seq, bytes.Clone(model)})
					}
				}
				write(true)
				path := filepath.Join(o.Directory, v.log.state.name())
				first, err := os.Stat(path)
				must(t, err)
				write(false)
				write(false)
				must(t, v.Flush())
				confirmed = append(confirmed, confirmation{seq, bytes.Clone(model)})
				stable, err := os.Stat(path)
				must(t, err)
				write(false)
				must(t, v.Close())
				image := readFile(t, path)
				changed := bytes.Clone(image)
				pos := first.Size() + r.Int63n(stable.Size()-first.Size())
				changed[pos] ^= 1 << r.Intn(8)
				must(t, os.WriteFile(path, changed, 0600))
				refuse(t, o)
				// A complete frame boundary is particularly easy to misclassify.
				missing := r.Int63n(stable.Size())
				if round%2 == 0 {
					missing = first.Size()
				}
				must(t, os.WriteFile(path, image[:missing], 0600))
				refuse(t, o)

				cut := int(stable.Size()) + r.Intn(len(image)-int(stable.Size()))
				switch round % 4 {
				case 0:
					cut = int(stable.Size()) + r.Intn(frameHeader)
				case 1:
					cut = len(image) - 1 - r.Intn(32)
				}
				must(t, os.WriteFile(path, image[:cut], 0600))
				recovered := mount(t, o)
				ack := confirmed[len(confirmed)-1]
				if recovered.log.seq != ack.seq || recovered.log.end != stable.Size() {
					t.Fatalf("round %d: incorrect high-water mark", round)
				}
				checkData(t, recovered, ack.data)
				must(t, recovered.Close())
			}
			t.Logf("50 torn tails recovered, %d barrier witnesses, 50 corrupt middles and 50 missing acknowledged prefixes rejected", len(confirmed))
		})
	}
}

func TestWitnessAndFrameIntegrity(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	v := mount(t, o)
	o.Create = false
	refuse(t, o) // local ownership excludes duplicate mounts
	must(t, v.Write(t.Context(), 0, []byte("durable"), true))
	must(t, v.Write(t.Context(), 0, []byte("volatile"), false))
	must(t, v.Write(t.Context(), PageSize, []byte("suffix"), false))
	path := filepath.Join(o.Directory, v.log.state.name())
	must(t, v.Close())
	image := readFile(t, path)
	for _, pos := range []int{frameOverhead + PageSize + 20, frameOverhead + PageSize + frameHeader, len(image) - 1} {
		changed := bytes.Clone(image)
		changed[pos] ^= 1
		must(t, os.WriteFile(path, changed, 0600))
		refuse(t, o)
	}
	must(t, os.WriteFile(path, image, 0600))
	recovered := mount(t, o)
	checkData(t, recovered, []byte("volatile"))
	must(t, recovered.Close())
	state := filepath.Join(o.Directory, stateFile)
	raw := readFile(t, state)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(state, raw, 0600))
	refuse(t, o)
	must(t, os.Remove(state))
	refuse(t, o)
}

// Include both the witness and the active generation in the evidence.
func directoryImage(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	files := make(map[string][]byte)
	for _, entry := range entries {
		files[entry.Name()] = readFile(t, filepath.Join(dir, entry.Name()))
	}
	return files
}

func TestRecoveryReclaimsOrphans(t *testing.T) {
	for _, fault := range []string{"none", "witness", "frame"} {
		t.Run(fault, func(t *testing.T) {
			o := options(t, NewMemoryBackend(), 1)
			v := mount(t, o)
			must(t, v.Write(t.Context(), 0, []byte("base"), false))
			must(t, v.Write(t.Context(), PageSize, []byte("data"), false))
			seal(t, v)
			must(t, v.Write(t.Context(), 0, []byte("live"), true))
			current := v.log.state.name()
			must(t, v.Close())
			o.Create = false
			orphans := []string{".pending-left", ".rotate-left", "0000000000000000.wal", "0000000000000001.wal"}
			keep := []string{"0000000000000003.wal", "0.wal", "bad00000000000zz.wal", "archive.wal.bak", "notes"}
			for _, name := range append(orphans, keep...) {
				must(t, os.WriteFile(filepath.Join(o.Directory, name), []byte(name), 0600))
			}
			if fault != "none" {
				name := current
				if fault == "witness" {
					name = stateFile
				}
				path := filepath.Join(o.Directory, name)
				image := readFile(t, path)
				image[len(image)-1] ^= 1
				must(t, os.WriteFile(path, image, 0600))
			}
			want := directoryImage(t, o.Directory)
			if fault == "none" {
				v = mount(t, o)
				checkData(t, v, []byte("live"))
				for _, name := range orphans {
					delete(want, name)
				}
			} else {
				refuse(t, o)
			}
			if got := directoryImage(t, o.Directory); !maps.EqualFunc(got, want, bytes.Equal) {
				t.Fatal("unexpected changes to recovery files")
			}
		})
	}
}

func TestProcessKill(t *testing.T) {
	// The child shares only the directory backend and WAL with the parent.
	const key = "SBD_TEST_CHILD_DIR"
	dir := os.Getenv(key)
	child := dir != ""
	if !child {
		dir = t.TempDir()
	}
	backend, err := NewDirectoryBackend(filepath.Join(dir, "objects"))
	must(t, err)
	local := filepath.Join(dir, "local")
	must(t, os.MkdirAll(local, 0700))
	o := Options{Backend: backend, Directory: local, VolumeID: "kill", WriterEpoch: 1, Size: 2 * PageSize, Create: child}
	if child {
		v := mount(t, o)
		must(t, v.Write(t.Context(), 0, []byte("base"), true))
		seal(t, v)
		must(t, v.Write(t.Context(), PageSize, []byte("after"), false))
		must(t, v.Flush())
		must(t, v.Write(t.Context(), PageSize+5, []byte("fua"), true))
		fmt.Println("stable")
		time.Sleep(30 * time.Second)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessKill$")
	cmd.Env = append(os.Environ(), key+"="+dir)
	out, err := cmd.StdoutPipe()
	must(t, err)
	cmd.Stderr = os.Stderr
	must(t, cmd.Start())
	line, err := bufio.NewReader(out).ReadString('\n')
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	must(t, err)
	must(t, killErr)
	if line != "stable\n" || waitErr == nil || ctx.Err() != nil {
		t.Fatalf("unexpected child result %q %v", line, waitErr)
	}
	v := mount(t, o)
	want := make([]byte, 2*PageSize)
	copy(want, "base")
	copy(want[PageSize:], "afterfua")
	checkData(t, v, want)
}

func TestBarrierFailures(t *testing.T) {
	for _, op := range []string{"append", "sync", "fua"} {
		t.Run(op, func(t *testing.T) {
			o := options(t, NewMemoryBackend(), 1)
			v := mount(t, o)
			if op == "sync" {
				must(t, v.Write(t.Context(), 0, []byte("pending"), false))
			}
			must(t, v.log.file.Close())
			if op != "sync" {
				if err := v.Write(t.Context(), 0, []byte{1}, op == "fua"); err == nil {
					t.Fatal("expected WAL write failure")
				}
			}
			for range 2 {
				if err := v.Flush(); err == nil {
					t.Fatal("lost barrier failure")
				}
			}
			// Restore a live descriptor for the ordinary Close cleanup.
			must(t, v.log.open())
		})
	}
	o := options(t, NewMemoryBackend(), 1)
	o.MaxWALBytes = frameOverhead + PageSize
	v := mount(t, o)
	must(t, v.Write(t.Context(), 0, []byte("one"), false))
	if !errors.Is(v.Write(t.Context(), 0, []byte("two"), false), ErrFull) || !errors.Is(v.Flush(), ErrFull) {
		t.Fatal("lost quota error")
	}
	checkData(t, v, []byte("one"))
	seal(t, v)
	must(t, v.Write(t.Context(), 0, []byte("two"), true))
}

func TestFUAWitness(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	v := mount(t, o)
	p := connect(t, v)
	p.command(1, 0, 0, 4, []byte("prev"), 0)
	p.command(1, 1, 4, 3, []byte("fua"), 0)
	p.disconnect()
	path := filepath.Join(o.Directory, v.log.state.name())
	must(t, v.Close())
	o.Create = false
	v = mount(t, o)
	checkData(t, v, []byte("prevfua"))
	if v.log.state.Stable != 2 {
		t.Fatal("FUA did not persist its high-water mark")
	}
	must(t, v.Close())
	must(t, os.Truncate(path, frameOverhead+PageSize))
	refuse(t, o)
}

// Force the metadata rename to fail after a complete WAL append and sync.
// The client must see an I/O error even though the data frame is intact.
func TestFUACommitFailure(t *testing.T) {
	o := options(t, NewMemoryBackend(), 1)
	v := mount(t, o)
	p := connect(t, v)
	p.command(1, 1, 0, 3, []byte("old"), 0)
	state := filepath.Join(o.Directory, stateFile)
	backup := state + ".saved"
	must(t, os.Rename(state, backup))
	must(t, os.Mkdir(state, 0700))
	p.command(1, 1, PageSize, 3, []byte("new"), 5)
	must(t, os.Remove(state))
	must(t, os.Rename(backup, state))
	p.command(3, 0, 0, 0, nil, 5)
	p.command(3, 0, 0, 0, nil, 5)
	p.disconnect()
	if v.log.seq != 2 || v.log.state.Stable != 1 {
		t.Fatal("failed FUA advanced the witness")
	}
	path := filepath.Join(o.Directory, v.log.state.name())
	must(t, v.Close())
	must(t, os.Truncate(path, frameOverhead+PageSize+frameHeader))
	o.Create = false
	v = mount(t, o)
	want := make([]byte, o.Size)
	copy(want, "old")
	checkData(t, v, want)
}
