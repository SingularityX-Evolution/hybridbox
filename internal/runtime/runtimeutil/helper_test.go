package runtimeutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func helperELF() []byte {
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], 2)
	binary.LittleEndian.PutUint16(b[18:], 183)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint16(b[52:], 64)
	return b
}

func TestLoadGuestHelperValidatesUploadedBytesAndBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper")
	data := helperELF()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	helper, err := LoadGuestHelper(path, "arm64")
	if err != nil || !bytes.Equal(helper.Data, data) {
		t.Fatalf("valid helper: %v", err)
	}
	sum := sha256.Sum256(data)
	if helper.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("digest does not bind uploaded bytes")
	}
	if err = os.WriteFile(path, []byte("replaced after validation"), 0600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(helper.Data, data) {
		t.Fatal("validated snapshot changed with on-disk file")
	}
	if _, err = LoadGuestHelper(path, "arm64"); err == nil {
		t.Fatal("non-ELF accepted")
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "unsupported"} {
		if _, err = LoadGuestHelper(path, arch); err == nil {
			t.Fatal("wrong architecture accepted", arch)
		}
	}
	if _, err = LoadGuestHelper(filepath.Base(path), "arm64"); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err = LoadGuestHelper(filepath.Dir(path), "arm64"); err == nil {
		t.Fatal("directory accepted")
	}
	if err = os.Truncate(path, (64<<20)+1); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadGuestHelper(path, "arm64"); err == nil {
		t.Fatal("oversized helper accepted")
	}
}

type helperRunner struct {
	t          *testing.T
	input      []byte
	output     []byte
	fail       bool
	command    string
	invocation []string
}

func (r *helperRunner) Run(_ context.Context, _ []string, input []byte, name string, args ...string) ([]byte, error) {
	r.input = append([]byte(nil), input...)
	r.command = args[len(args)-1]
	r.invocation = append([]string{name}, args...)
	if name != "ssh" {
		r.t.Fatal("helper upload bypassed pinned SSH")
	}
	if err := exec.Command("sh", "-n", "-c", r.command).Run(); err != nil {
		r.t.Fatal("invalid fixed installer shell", err)
	}
	if r.fail {
		return nil, errors.New("interrupted upload")
	}
	return r.output, nil
}

func TestInstallGuestHelperRequiresPinnedEndpointAndMatchingDigest(t *testing.T) {
	data := helperELF()
	sum := sha256.Sum256(data)
	helper := GuestHelper{Data: data, SHA256: hex.EncodeToString(sum[:])}
	ep := protocol.GuestEndpoint{Address: "127.0.0.1:60022", User: "sbx", PrivateKeyPath: "/owned/key", KnownHostsPath: "/owned/known"}
	r := &helperRunner{t: t, output: []byte(helper.SHA256 + "  /usr/local/bin/sbx-guest-helper\n")}
	if err := InstallGuestHelper(context.Background(), r, ep, helper); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.input, data) {
		t.Fatal("upload bytes changed")
	}
	joined := strings.Join(r.invocation, " ")
	for _, want := range []string{"StrictHostKeyChecking=yes", "ForwardAgent=no", "IdentitiesOnly=yes", "UserKnownHostsFile=/owned/known", "sudo -n", "mktemp", "trap", "set -e;"} {
		if !strings.Contains(joined, want) {
			t.Fatal("missing install boundary", want)
		}
	}
	r.output = []byte(strings.Repeat("0", 64) + "  /usr/local/bin/sbx-guest-helper\n")
	if err := InstallGuestHelper(context.Background(), r, ep, helper); err == nil {
		t.Fatal("incorrect guest checksum accepted")
	}
	r.fail = true
	if err := InstallGuestHelper(context.Background(), r, ep, helper); err == nil {
		t.Fatal("failed upload accepted")
	}
	for _, address := range []string{"-oProxyCommand=evil:22", "example.invalid:22", "127.0.0.1:0"} {
		other := ep
		other.Address = address
		if err := InstallGuestHelper(context.Background(), r, other, helper); err == nil {
			t.Fatal("invalid management endpoint accepted", address)
		}
	}
	helper.Data[0] = 0
	if err := InstallGuestHelper(context.Background(), r, ep, helper); err == nil {
		t.Fatal("mutated validated bytes accepted")
	}
}
