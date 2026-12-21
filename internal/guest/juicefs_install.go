package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const JuiceFSVersion = "1.3.1"
const JuiceFSPath = "/usr/local/bin/juicefs"
const MaxJuiceFSArchive = 128 << 20
const maxJuiceFSBinary = 160 << 20

// These are official release-asset SHA256 values, also recorded in
// images/manifest.json. Changing them requires an explicit component upgrade.
var juiceFSArchives = map[string]string{
	"arm64": "c29bff8f609366011cee03b9abcc76c11a06308b2c314364b8c340a2bfbc6c48",
	"amd64": "eb67a7be5d174b420cb3734d441971b3a462ab522b78ad2a6ed993e7deddcd44",
}

// VerifyJuiceFSArchive accepts only the pinned official archive for the target
// guest architecture. No member is extracted to a caller-selected filesystem path.
func VerifyJuiceFSArchive(raw []byte, arch string) ([]byte, string, error) {
	expected, ok := juiceFSArchives[arch]
	if !ok {
		return nil, "", errors.New("unsupported JuiceFS architecture")
	}
	if len(raw) == 0 || len(raw) > MaxJuiceFSArchive {
		return nil, "", errors.New("invalid JuiceFS archive size")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expected {
		return nil, "", errors.New("JuiceFS archive does not match pinned release")
	}
	binary, err := juiceFSMember(raw, arch)
	if err != nil {
		return nil, "", err
	}
	sum = sha256.Sum256(binary)
	return binary, hex.EncodeToString(sum[:]), nil
}

func juiceFSMember(raw []byte, arch string) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("invalid JuiceFS archive compression")
	}
	defer z.Close()
	reader := tar.NewReader(io.LimitReader(z, maxJuiceFSBinary+(8<<20)))
	var binary []byte
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid JuiceFS archive")
		}
		if header.Name != "juicefs" {
			continue
		}
		if binary != nil || header.Typeflag != tar.TypeReg || header.Size < 64 || header.Size > maxJuiceFSBinary {
			return nil, errors.New("invalid JuiceFS binary member")
		}
		binary, err = io.ReadAll(io.LimitReader(reader, maxJuiceFSBinary+1))
		if err != nil || int64(len(binary)) != header.Size {
			return nil, errors.New("truncated JuiceFS binary")
		}
	}
	if len(binary) == 0 {
		return nil, errors.New("JuiceFS binary missing")
	}
	image, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil {
		return nil, errors.New("JuiceFS must be a Linux ELF executable")
	}
	defer image.Close()
	want := map[string]elf.Machine{"arm64": elf.EM_AARCH64, "amd64": elf.EM_X86_64}
	if image.Class != elf.ELFCLASS64 || image.Machine != want[arch] || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return nil, errors.New("JuiceFS ELF architecture mismatch")
	}
	return binary, nil
}

// InstallJuiceFSHelper is a narrow sudo command: archive bytes on stdin, no
// caller-controlled path, URL, command, digest or version. The guest independently
// authenticates the same release before atomically replacing the fixed binary.
func InstallJuiceFSHelper(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("JuiceFS installation requires guest root")
	}
	raw, err := io.ReadAll(io.LimitReader(in, MaxJuiceFSArchive+1))
	if err != nil {
		return errors.New("cannot read JuiceFS archive")
	}
	binary, digest, err := VerifyJuiceFSArchive(raw, runtime.GOARCH)
	if err != nil {
		return err
	}
	if err = safeMkdir(filepath.Dir(JuiceFSPath), 0755); err != nil {
		return errors.New("unsafe JuiceFS destination directory")
	}
	if info, err := os.Lstat(JuiceFSPath); err == nil && !info.Mode().IsRegular() {
		return errors.New("JuiceFS destination is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(JuiceFSPath), ".sbx-juicefs-*")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if _, err = file.Write(binary); err != nil {
		file.Close()
		return err
	}
	if err = file.Chmod(0755); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(path, JuiceFSPath); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(JuiceFSPath))
	if err != nil {
		return err
	}
	err = directory.Sync()
	_ = directory.Close()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(Reply{ArtifactSHA256: digest})
}

func installedJuiceFS() Reply {
	info, err := os.Lstat(JuiceFSPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() > maxJuiceFSBinary {
		return Reply{Error: "verified JuiceFS binary unavailable"}
	}
	file, err := os.Open(JuiceFSPath)
	if err != nil {
		return Reply{Error: "verified JuiceFS binary unavailable"}
	}
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, io.LimitReader(file, maxJuiceFSBinary+1)); err != nil {
		return Reply{Error: "cannot verify installed JuiceFS"}
	}
	return Reply{ArtifactSHA256: hex.EncodeToString(hash.Sum(nil))}
}
