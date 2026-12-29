package storage

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// EnsureJuiceFS installs only the pinned official archive from a node-admin
// staged regular file. arch comes from the selected local environment recipe.
// It performs no downloads and accepts no path from the remote sandbox request.
const maxStoragePluginSize = 160 << 20

// EnsureStoragePlugin transfers a node-staged Linux plugin to the fixed guest
// location. No profile field can select the source, destination or digest.
func EnsureStoragePlugin(ctx context.Context, endpoint protocol.GuestEndpoint, driver, binaryPath, arch string) error {
	info, err := os.Lstat(binaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 || info.Size() < 64 || info.Size() > maxStoragePluginSize {
		return errors.New("storage plugin requires an administrator-staged executable regular file")
	}
	file, err := os.Open(binaryPath)
	if err != nil {
		return errors.New("storage plugin unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return errors.New("storage plugin changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxStoragePluginSize+1))
	if err != nil || len(raw) > maxStoragePluginSize {
		return errors.New("cannot read storage plugin")
	}
	digest, err := guest.VerifyStoragePlugin(raw, driver, arch)
	if err != nil {
		return err
	}
	client := guest.NewSSH(endpoint)
	current, err := client.Call(ctx, guest.Request{Action: "storage-plugin-ready", StoragePlugin: driver})
	if err == nil && current.ArtifactSHA256 == digest {
		return nil
	}
	installed, err := client.InstallStoragePlugin(ctx, driver, raw)
	if err != nil {
		return err
	}
	if installed.ArtifactSHA256 != digest {
		return errors.New("guest storage plugin installed digest mismatch")
	}
	confirmed, err := client.Call(ctx, guest.Request{Action: "storage-plugin-ready", StoragePlugin: driver})
	if err != nil || confirmed.ArtifactSHA256 != digest {
		return errors.New("guest storage plugin verification failed after installation")
	}
	return nil
}

func EnsureJuiceFS(ctx context.Context, endpoint protocol.GuestEndpoint, archivePath, arch string) error {
	info, err := os.Lstat(archivePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > guest.MaxJuiceFSArchive {
		return errors.New("JuiceFS requires a staged official archive regular file")
	}
	file, err := os.Open(archivePath)
	if err != nil {
		return errors.New("JuiceFS archive unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return errors.New("JuiceFS archive changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(file, guest.MaxJuiceFSArchive+1))
	if err != nil {
		return errors.New("cannot read JuiceFS archive")
	}
	_, digest, err := guest.VerifyJuiceFSArchive(raw, arch)
	if err != nil {
		return err
	}
	client := guest.NewSSH(endpoint)
	current, err := client.Call(ctx, guest.Request{Action: "juicefs-ready"})
	if err == nil && current.ArtifactSHA256 == digest {
		return nil
	}
	installed, err := client.InstallJuiceFS(ctx, raw)
	if err != nil {
		return err
	}
	if installed.ArtifactSHA256 != digest {
		return errors.New("guest JuiceFS installed digest mismatch")
	}
	confirmed, err := client.Call(ctx, guest.Request{Action: "juicefs-ready"})
	if err != nil || confirmed.ArtifactSHA256 != digest {
		return errors.New("guest JuiceFS verification failed after installation")
	}
	return nil
}
