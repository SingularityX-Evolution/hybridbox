package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

func TestDaemonHelpAndRedaction(t *testing.T) {
	var out bytes.Buffer
	err := run(t.Context(), []string{"daemon", "--help"}, nil, &out, &out)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(out.String(), "compute_quota=0") || !strings.Contains(out.String(), "--upstream-file") {
		t.Fatal("missing daemon help")
	}
	for _, args := range [][]string{
		{"daemon", "--http://user:pass@local:7890"},
		{"daemon", "--node", "creator", "--derp-map", "https://user:pass@relay"},
		{"daemon", "--node", "creator", "--derp-map", "https://relay", "--upstream-file", "http://user:pass@local:7890"},
	} {
		out.Reset()
		err := run(t.Context(), args, nil, &out, &out)
		if err == nil || strings.Contains(fmt.Sprint(err)+out.String(), "pass") {
			t.Fatal("invalid input accepted or credentials disclosed")
		}
	}
}
func TestDaemonPrivateUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upstream")
	if err := client.WritePrivateFile(path, []byte("socks5h://user:pass@127.0.0.1:7891\n")); err != nil {
		t.Fatal(err)
	}
	u, err := readUpstream(path)
	if err != nil || u.Kind() != "socks5" {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err = readUpstream(path); err == nil {
			t.Fatal("read public file")
		}
	}
}

func TestDaemonKeyPathBareFilename(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	a := app{config: "client.json"}
	path, err := a.daemonKeyPath("creator")
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) || filepath.Dir(path) != cwd || filepath.Base(path) != "egress-creator.json" || filepath.Clean(path) != path {
		t.Fatalf("key path %q must be absolute and next to client.json", path)
	}
}
