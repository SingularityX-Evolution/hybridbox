package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"testing"
)

func tinyELF(machine uint16) []byte {
	b := make([]byte, 64)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	binary.LittleEndian.PutUint16(b[16:], 2)
	binary.LittleEndian.PutUint16(b[18:], machine)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint16(b[52:], 64)
	return b
}

func testArchive(t *testing.T, headers []tar.Header, contents [][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for i := range headers {
		if err := w.WriteHeader(&headers[i]); err != nil {
			t.Fatal(err)
		}
		if len(contents[i]) > 0 {
			if _, err := w.Write(contents[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestJuiceFSArchiveRequiresOfficialPinnedRelease(t *testing.T) {
	raw := testArchive(t, []tar.Header{{Name: "juicefs", Mode: 0755, Size: 64}}, [][]byte{tinyELF(183)})
	for name, tc := range map[string]struct {
		raw  []byte
		arch string
	}{
		"untrusted": {raw, "arm64"},
		"empty":     {nil, "arm64"},
		"wrongarch": {raw, "riscv64"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := VerifyJuiceFSArchive(tc.raw, tc.arch); err == nil {
				t.Fatal("unverified release accepted")
			}
		})
	}
}

func TestJuiceFSArchiveMemberIsBoundedRegularTargetArchitecture(t *testing.T) {
	header := tar.Header{Name: "juicefs", Mode: 0755, Size: 64}
	arm := tinyELF(183)
	raw := testArchive(t, []tar.Header{header}, [][]byte{arm})
	if got, err := juiceFSMember(raw, "arm64"); err != nil || !bytes.Equal(got, arm) {
		t.Fatalf("valid member failed: %v", err)
	}
	for name, tc := range map[string]struct {
		headers  []tar.Header
		contents [][]byte
	}{
		"wrong-architecture": {[]tar.Header{header}, [][]byte{tinyELF(62)}},
		"not-ELF":            {[]tar.Header{header}, [][]byte{make([]byte, 64)}},
		"duplicate":          {[]tar.Header{header, header}, [][]byte{arm, arm}},
		"symlink":            {[]tar.Header{{Name: "juicefs", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"}}, [][]byte{nil}},
		"path-traversal":     {[]tar.Header{{Name: "../../juicefs", Size: 64}}, [][]byte{arm}},
		"missing":            {[]tar.Header{{Name: "README", Size: 64}}, [][]byte{arm}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := juiceFSMember(testArchive(t, tc.headers, tc.contents), "arm64"); err == nil {
				t.Fatal("unsafe executable member accepted")
			}
		})
	}
}

func TestOfficialJuiceFSArchive(t *testing.T) {
	path := os.Getenv("SBX_TEST_JUICEFS_ARCHIVE")
	if path == "" {
		t.Skip("set SBX_TEST_JUICEFS_ARCHIVE to a staged official Linux archive")
	}
	arch := os.Getenv("SBX_TEST_JUICEFS_ARCH")
	if arch == "" {
		arch = "arm64"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, digest, err := VerifyJuiceFSArchive(raw, arch)
	if err != nil || len(b) == 0 || len(digest) != 64 {
		t.Fatalf("official archive: %v", err)
	}
	t.Logf("official JuiceFS %s %s verified; executable SHA256 %s", JuiceFSVersion, arch, digest)
	raw[len(raw)/2] ^= 1
	if _, _, err = VerifyJuiceFSArchive(raw, arch); err == nil {
		t.Fatal("modified official release accepted")
	}
}
