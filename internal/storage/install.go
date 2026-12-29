package storage

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/SingularityX-Evolution/hybridbox/internal/fuseplugin"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// EnsureStoragePlugin transfers a node-staged Linux plugin to the fixed guest
// location. No profile field can select the source, destination or digest.
func EnsureStoragePlugin(ctx context.Context, endpoint protocol.GuestEndpoint, driver, binaryPath, arch string) error {
	file, err := fuseplugin.OpenBinary(binaryPath, false)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, fuseplugin.MaxBinarySize+1))
	if err != nil || len(raw) > fuseplugin.MaxBinarySize {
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

// EnsureJuiceFS installs only the pinned official archive from a node-admin
// staged regular file. arch comes from the selected local environment recipe.
// It performs no downloads and accepts no path from the remote sandbox request.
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
