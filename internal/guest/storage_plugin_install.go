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

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxStoragePluginBinary = fuseplugin.MaxBinarySize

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
		return Reply{ErrorCode: protocol.InvalidStorageDriver, Error: "invalid storage plugin driver"}
	}
	file, err := fuseplugin.OpenBinary(StoragePluginPath(driver), true)
	if err != nil {
		return Reply{ErrorCode: protocol.StoragePluginNotInstalled, Error: "storage plugin binary unavailable"}
	}
	defer file.Close()
	hash := sha256.New()
	if n, err := io.Copy(hash, io.LimitReader(file, maxStoragePluginBinary+1)); err != nil || n > maxStoragePluginBinary || n < 64 {
		return Reply{ErrorCode: protocol.StorageInstallFailed, Error: "cannot verify storage plugin"}
	}
	return Reply{ArtifactSHA256: hex.EncodeToString(hash.Sum(nil))}
}

// InstallStoragePluginHelper installs only a validated Linux binary at a fixed
// driver-owned path. The driver name is an enum, never a filesystem path.
func InstallStoragePluginHelper(driver string, in io.Reader, out io.Writer) error {
	reply, err := installStoragePlugin(driver, in)
	if err != nil {
		reply = Reply{ErrorCode: protocol.StorageInstallFailed, Error: "storage plugin installation rejected"}
	}
	return json.NewEncoder(out).Encode(reply)
}

func installStoragePlugin(driver string, in io.Reader) (Reply, error) {
	if os.Geteuid() != 0 || !ValidStoragePluginDriver(driver) {
		return Reply{}, errors.New("storage plugin installation requires guest root and a valid driver")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxStoragePluginBinary+1))
	if err != nil || len(raw) > maxStoragePluginBinary {
		return Reply{}, errors.New("cannot read storage plugin")
	}
	digest, err := VerifyStoragePlugin(raw, driver, runtime.GOARCH)
	if err != nil {
		return Reply{}, err
	}
	destination := StoragePluginPath(driver)
	if err := safeMkdir(filepath.Dir(destination), 0755); err != nil {
		return Reply{}, errors.New("unsafe storage plugin destination")
	}
	if info, err := os.Lstat(destination); err == nil && !info.Mode().IsRegular() {
		return Reply{}, errors.New("storage plugin destination is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Reply{}, err
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".hbx-fuse-*")
	if err != nil {
		return Reply{}, err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if _, err = file.Write(raw); err != nil {
		_ = file.Close()
		return Reply{}, err
	}
	if err = file.Chown(0, 0); err != nil {
		_ = file.Close()
		return Reply{}, err
	}
	if err = file.Chmod(0755); err != nil {
		_ = file.Close()
		return Reply{}, err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return Reply{}, err
	}
	if err = file.Close(); err != nil {
		return Reply{}, err
	}
	if err = os.Rename(temporary, destination); err != nil {
		return Reply{}, err
	}
	verified := installedStoragePlugin(driver)
	if verified.ArtifactSHA256 != digest {
		return Reply{}, errors.New("installed file verification failed")
	}
	return verified, nil
}
