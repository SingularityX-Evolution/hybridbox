package runtimeutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const HelperDigestCommand = "/usr/bin/sha256sum /usr/local/bin/sbx-guest-helper"

type GuestHelper struct {
	Data   []byte
	SHA256 string
}

// LoadGuestHelper validates the same bounded bytes that will be uploaded, not a
// separately reopened path. Only the unprivileged node reads this approved file.
func LoadGuestHelper(path, arch string) (GuestHelper, error) {
	var helper GuestHelper
	if !filepath.IsAbs(path) {
		return helper, errors.New("guest helper path must be absolute")
	}
	f, err := os.Open(path)
	if err != nil {
		return helper, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return helper, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return helper, errors.New("guest helper must be a regular file within 64 MiB")
	}
	helper.Data, err = io.ReadAll(io.LimitReader(f, (64<<20)+1))
	if err != nil {
		return helper, err
	}
	if len(helper.Data) > 64<<20 {
		return GuestHelper{}, errors.New("guest helper exceeds size budget")
	}
	binary, err := elf.NewFile(bytes.NewReader(helper.Data))
	if err != nil {
		return GuestHelper{}, fmt.Errorf("guest helper must be a Linux ELF binary: %w", err)
	}
	defer binary.Close()
	machine := map[string]elf.Machine{"arm64": elf.EM_AARCH64, "amd64": elf.EM_X86_64}[arch]
	if machine == 0 || binary.Machine != machine || binary.Class != elf.ELFCLASS64 ||
		binary.Data != elf.ELFDATA2LSB || binary.Type != elf.ET_EXEC && binary.Type != elf.ET_DYN {
		return GuestHelper{}, errors.New("guest helper ELF architecture or executable format mismatch")
	}
	sum := sha256.Sum256(helper.Data)
	helper.SHA256 = hex.EncodeToString(sum[:])
	return helper, nil
}

func CheckHelperDigest(output []byte, want string) error {
	fields := strings.Fields(string(output))
	if !ValidSHA(want) || len(fields) != 2 || fields[0] != want || fields[1] != "/usr/local/bin/sbx-guest-helper" {
		return errors.New("guest helper digest does not match the approved binary")
	}
	return nil
}

// InstallGuestHelper uses only fixed remote paths and pins the management SSH
// identity. The privileged host helper never opens an agent-provided binary path.
func InstallGuestHelper(ctx context.Context, runner Runner, ep protocol.GuestEndpoint, helper GuestHelper) error {
	host, port, err := net.SplitHostPort(ep.Address)
	if err != nil {
		return err
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || net.ParseIP(host) == nil ||
		ep.User != "sbx" || !filepath.IsAbs(ep.PrivateKeyPath) || !filepath.IsAbs(ep.KnownHostsPath) {
		return errors.New("invalid pinned guest management endpoint")
	}
	sum := sha256.Sum256(helper.Data)
	if hex.EncodeToString(sum[:]) != helper.SHA256 {
		return errors.New("helper bytes changed after validation")
	}
	command := "set -e; sudo -n sh -c 'set -eu; umask 022; p=$(mktemp -p /usr/local/bin); trap '\\''rm -f \"$p\"'\\'' EXIT; cat > \"$p\"; chmod 755 \"$p\"; mv -f \"$p\" /usr/local/bin/sbx-guest-helper'; " + HelperDigestCommand
	output, err := runner.Run(ctx, nil, helper.Data, "ssh", "-F", "/dev/null",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no",
		"-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
		"-o", "UserKnownHostsFile="+ep.KnownHostsPath, "-i", ep.PrivateKeyPath,
		"-p", port, ep.User+"@"+host, command)
	if err != nil {
		return err
	}
	return CheckHelperDigest(output, helper.SHA256)
}
