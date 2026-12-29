package guest

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxStoragePluginBinary = 160 << 20

func ValidStoragePluginDriver(driver string) bool {
	switch driver {
	case protocol.StorageDriverLayerFS, protocol.StorageDriverJuiceFS, protocol.StorageDriverSSHFS, protocol.StorageDriverOSSFS:
		return true
	default:
		return false
	}
}

func StoragePluginPath(driver string) string {
	return "/usr/local/bin/hbx-fuse-" + driver
}

func VerifyStoragePlugin(raw []byte, driver, arch string) (string, error) {
	if !ValidStoragePluginDriver(driver) || len(raw) < 64 || len(raw) > maxStoragePluginBinary {
		return "", errors.New("invalid storage plugin binary")
	}
	image, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("storage plugin must be a Linux ELF executable")
	}
	defer image.Close()
	want := map[string]elf.Machine{"arm64": elf.EM_AARCH64, "amd64": elf.EM_X86_64}
	machine, ok := want[arch]
	if !ok || image.Class != elf.ELFCLASS64 || image.Machine != machine || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return "", errors.New("storage plugin ELF architecture mismatch")
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func installedStoragePlugin(driver string) Reply {
	if !ValidStoragePluginDriver(driver) {
		return Reply{Error: "invalid storage plugin driver"}
	}
	path := StoragePluginPath(driver)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() > maxStoragePluginBinary {
		return Reply{Error: "storage plugin binary unavailable"}
	}
	file, err := os.Open(path)
	if err != nil {
		return Reply{Error: "storage plugin binary unavailable"}
	}
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, io.LimitReader(file, maxStoragePluginBinary+1)); err != nil {
		return Reply{Error: "cannot verify storage plugin"}
	}
	return Reply{ArtifactSHA256: hex.EncodeToString(hash.Sum(nil))}
}

// InstallStoragePluginHelper installs only a validated Linux binary at a fixed
// driver-owned path. The driver name is an enum, never a filesystem path.
func InstallStoragePluginHelper(driver string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 || !ValidStoragePluginDriver(driver) {
		return errors.New("storage plugin installation requires guest root and a valid driver")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxStoragePluginBinary+1))
	if err != nil || len(raw) > maxStoragePluginBinary {
		return errors.New("cannot read storage plugin")
	}
	digest, err := VerifyStoragePlugin(raw, driver, runtime.GOARCH)
	if err != nil {
		return err
	}
	destination := StoragePluginPath(driver)
	if err := safeMkdir(filepath.Dir(destination), 0755); err != nil {
		return errors.New("unsafe storage plugin destination")
	}
	if info, err := os.Lstat(destination); err == nil && !info.Mode().IsRegular() {
		return errors.New("storage plugin destination is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".hbx-fuse-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if _, err = file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Chmod(0755); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(temporary, destination); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(Reply{ArtifactSHA256: digest})
}
