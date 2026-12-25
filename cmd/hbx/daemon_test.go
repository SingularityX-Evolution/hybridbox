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

func TestDaemonKeyPathAcrossLogin(t *testing.T) {
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	a := app{config: defaultConfig, implicitConfig: true}
	oldDir, newDir := filepath.Join(cwd, ".sbx"), filepath.Join(cwd, ".hbx")
	const name = "egress-creator.json"
	check := func(dir string) {
		t.Helper()
		got, err := a.daemonKeyPath("creator")
		if err != nil || got != filepath.Join(dir, name) {
			t.Fatalf("key path = %q, %v, want key in %q", got, err, dir)
		}
	}
	write := func(dir, file string) {
		t.Helper()
		if err := client.EnsurePrivateDir(dir); err != nil {
			t.Fatal(err)
		}
		if err := client.WritePrivateFile(filepath.Join(dir, file), []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}

	write(oldDir, "client.json")
	check(oldDir) // First daemon launch with only the legacy login.
	write(oldDir, name)
	check(oldDir)
	if _, err := os.Lstat(newDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy login created the new config directory: %v", err)
	}
	write(newDir, "client.json")
	check(oldDir) // A new login must not rotate the registered peer key.
	a.implicitConfig = false
	check(newDir)
	a.implicitConfig = true
	write(newDir, name)
	check(newDir)
}

func TestDaemonKeyPathNewLogin(t *testing.T) {
	t.Chdir(t.TempDir())
	cfg, err := filepath.Abs(defaultConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.EnsurePrivateDir(filepath.Dir(cfg)); err != nil {
		t.Fatal(err)
	}
	if err := client.WritePrivateFile(cfg, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	a := app{config: defaultConfig, implicitConfig: true}
	path, err := a.daemonKeyPath("creator")
	if err != nil || path != filepath.Join(filepath.Dir(cfg), "egress-creator.json") {
		t.Fatalf("new key path = %q, %v", path, err)
	}
	if err := client.CreatePrivateFile(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(".sbx"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new login touched the legacy directory: %v", err)
	}
}

func TestDaemonKeyPathIgnoresLegacySymlink(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".sbx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("target", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "target"), filepath.Join(".sbx", "egress-creator.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	a := app{config: defaultConfig, implicitConfig: true}
	path, err := a.daemonKeyPath("creator")
	if err != nil || filepath.Base(filepath.Dir(path)) != ".hbx" {
		t.Fatalf("legacy symlink selected: %q, %v", path, err)
	}
}
