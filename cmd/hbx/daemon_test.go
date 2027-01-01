package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/go-jose/go-jose/v4"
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

func TestDaemonEmptySubscription(t *testing.T) {
	var out bytes.Buffer
	err := run(t.Context(), []string{"daemon", "--clash-subscription-file="}, nil, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "private subscription path required") {
		t.Fatal(err)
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

func TestCreatorLoginReloadKeepsAccountAndControl(t *testing.T) {
	token := func(sub, suffix string) string {
		return "fixture." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+sub+`"}`)) + "." + suffix
	}
	path := filepath.Join(t.TempDir(), "login.json")
	current := client.Config{URL: "https://control.example", Token: token("alice", "first"), Project: "poc"}
	for _, mode := range []string{"expired", "renewed", "other", "project", "origin"} {
		next := current
		next.Token = token("alice", "second")
		switch mode {
		case "expired":
			next = current
		case "other":
			next.Token = token("bob", "second")
		case "project":
			next.Project = "elsewhere"
		case "origin":
			next.URL = "https://other.example"
		}
		if err := client.Save(path, next); err != nil {
			t.Fatal(err)
		}
		got, ok := creatorLogin(t.Context(), path, current)
		if ok != (mode == "renewed") || ok && got != next || !ok && got != current {
			t.Fatal(mode)
		}
	}
}

func TestCreatorLoginRotatesVerifiedRefresh(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fixture", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("grant_type") != "refresh_token" || r.PostFormValue("refresh_token") != "fixture-one" || r.PostFormValue("client_id") != "cli" {
			w.WriteHeader(400)
			return
		}
		raw, _ := json.Marshal(map[string]any{"iss": server.URL, "aud": "cli", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()})
		signed, err := signer.Sign(raw)
		if err != nil {
			t.Error(err)
			return
		}
		id, err := signed.CompactSerialize()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"access_token": "fixture", "id_token": id, "refresh_token": "fixture-two"})
	})
	path := filepath.Join(t.TempDir(), "login.json")
	cfg := client.Config{URL: "https://control.example", Issuer: server.URL, ClientID: "cli", Token: "fixture." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + ".old", RefreshToken: "fixture-one"}
	if err := client.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	next, ok := creatorLogin(t.Context(), path, cfg)
	saved, err := client.Load(path)
	if !ok || err != nil || saved != next || next.Token == cfg.Token || next.RefreshToken != "fixture-two" {
		t.Fatal("verified login did not rotate")
	}
}
