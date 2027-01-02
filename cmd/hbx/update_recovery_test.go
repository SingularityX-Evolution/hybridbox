//go:build !windows

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

// Exercise the public enrollment and staging paths. All keys, slots and
// resumable bytes live only in this test's private installation.
type updateFixture struct {
	t                     *testing.T
	dir                   string
	target                upgrader.Target
	store                 *upgrader.StateStore
	root                  upgrader.Root
	roots, user, security []ed25519.PrivateKey
	issued                time.Time
	revision              string
}

func checkUpdate(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func updateJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	checkUpdate(t, e)
	return raw
}
func updateDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (f *updateFixture) write(name string, b []byte) {
	checkUpdate(f.t, os.WriteFile(filepath.Join(f.dir, name), b, 0600))
}
func (f *updateFixture) rotate() {
	keys := func() (upgrader.Keys, []ed25519.PrivateKey) {
		k := upgrader.Keys{Threshold: 2}
		var signers []ed25519.PrivateKey
		for range 2 {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			checkUpdate(f.t, err)
			k.Public = append(k.Public, hex.EncodeToString(pub))
			signers = append(signers, priv)
		}
		return k, signers
	}
	f.root = upgrader.Root{Type: "root-v2", Version: f.root.Version + 1, Expires: f.issued.Add(time.Hour)}
	f.root.Root, f.roots = keys()
	f.root.Privileged, _ = keys()
	f.root.User, f.user = keys()
	f.root.Security, f.security = keys()
}
func (f *updateFixture) sign(v any, keys []ed25519.PrivateKey) upgrader.Envelope {
	env := upgrader.Envelope{Signed: updateJSON(f.t, v)}
	for _, k := range keys {
		sig := ed25519.Sign(k, append([]byte("hybridbox-update-v2\x00"), env.Signed...))
		env.Signatures = append(env.Signatures, upgrader.Signature{KeyID: updateDigest(k.Public().(ed25519.PublicKey)), Sig: hex.EncodeToString(sig)})
	}
	return env
}
func (f *updateFixture) bundle(seq uint64, image []byte, revoked ...string) upgrader.Bundle {
	target := f.target
	asset := upgrader.Asset{Name: target.Role + "-" + target.OS + "-" + target.Arch, Format: "raw", Digest: updateDigest(image), Size: int64(len(image))}
	h := upgrader.Header{Type: "targets-v2", Target: target, Seq: seq, RootVersion: f.root.Version, Issued: f.issued, Expires: f.root.Expires}
	m := upgrader.Manifest{Header: h, Version: fmt.Sprintf("v1.0.%d", seq), Revision: strings.Repeat("a", 40), StateFormat: upgrader.Format, Assets: []upgrader.Asset{asset}}
	if f.revision != "" {
		m.Revision = f.revision
	}
	targets := f.sign(m, f.user)
	h.Type = "security-v2"
	advisory := upgrader.Advisory{Header: h, SecurityFix: f.target.Role == "agent", TargetsDigest: updateDigest(targets.Signed), Revoked: append([]string{}, revoked...)}
	return upgrader.Bundle{Roots: []upgrader.Envelope{}, Targets: targets, Security: f.sign(advisory, f.security)}
}
func (f *updateFixture) cache(b []byte) {
	f.write("download.part", b)
	f.write("progress.json", updateJSON(f.t, map[string]any{"digest": updateDigest(b), "size": len(b), "offset": len(b), "etag": `"fixture"`}))
}
func (f *updateFixture) load() upgrader.State {
	st, e := f.store.Load()
	checkUpdate(f.t, e)
	return st
}
func pendingUpdate(t *testing.T, daemon bool, old, candidate []byte) *updateFixture {
	t.Helper()
	return pendingRoleUpdate(t, updateOptions{daemon: daemon}.target(), old, candidate)
}
func pendingRoleUpdate(t *testing.T, target upgrader.Target, old, candidate []byte) *updateFixture {
	t.Helper()
	home, e := filepath.EvalSymlinks(t.TempDir())
	checkUpdate(t, e)
	t.Setenv("HOME", home)
	t.Setenv("HBX_CONFIG", "")
	dir := filepath.Join(home, ".hbx", "upgrader", target.Role)
	checkUpdate(t, os.MkdirAll(dir, 0700))
	s, e := upgrader.Open(dir)
	checkUpdate(t, e)
	t.Cleanup(func() { s.Close() })
	// This fixture has two signed test images and no actual runtime inventory.
	if target.Role == "agent" {
		s.AgentGuard = func(move func() error) error { return move() }
	}
	f := &updateFixture{t: t, dir: dir, store: s, target: target, issued: time.Now().UTC().Add(-time.Minute)}
	f.rotate()
	checkUpdate(t, os.WriteFile(s.Path(), old, 0700))
	doc := updateJSON(t, upgrader.Enrollment{Root: f.root, Target: target, Origin: "https://example.invalid", Initial: updateJSON(t, f.bundle(1, old))})
	f.write("enroll.json", doc)
	lock, e := s.Lock()
	checkUpdate(t, e)
	defer lock.Close()
	checkUpdate(t, s.Enroll(updateDigest(doc), target, time.Now()))
	st := f.load()
	f.write("release.json", updateJSON(t, f.bundle(2, candidate)))
	f.cache(candidate)
	checkUpdate(t, s.Prepare(t.Context(), &st, upgrader.DownloadOptions{}, false, func(context.Context, string, upgrader.Release) error { return nil }))
	if st.Journal.Phase != upgrader.Draining {
		t.Fatal("missing pending transaction")
	}
	return f
}

func TestCLIRevalidatesPendingUpdate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	old := []byte("#!/bin/sh\nexit 0\n")
	pending := []byte("#!/bin/sh\n# candidate\nexit 0\n")
	repair := []byte("#!/bin/sh\n# repair\nexit 0\n")
	for _, mode := range []string{"resume", "withdrawn", "tampered", "changed bytes", "same sequence revocation", "same sequence rotation", "higher sequence", "rotation and revocation"} {
		t.Run(mode, func(t *testing.T) {
			f := pendingUpdate(t, false, old, pending)
			initial := f.load()
			want := old
			switch mode {
			case "resume":
				// This must reuse the verified staged file without another transfer.
				checkUpdate(t, os.Remove(filepath.Join(f.dir, "download.part")))
				want = pending
			case "withdrawn":
				checkUpdate(t, os.Remove(filepath.Join(f.dir, "release.json")))
			case "tampered":
				b := f.bundle(2, pending)
				b.Security.Signatures = b.Security.Signatures[:1]
				f.write("release.json", updateJSON(t, b))
			case "changed bytes":
				f.write("release.json", append(updateJSON(t, f.bundle(2, pending)), '\n'))
			case "same sequence revocation":
				f.write("release.json", updateJSON(t, f.bundle(2, pending, initial.Highest.Digest)))
			case "same sequence rotation":
				previous := f.roots
				f.rotate()
				b := f.bundle(2, pending)
				b.Roots = []upgrader.Envelope{f.sign(f.root, append(previous, f.roots...))}
				f.write("release.json", updateJSON(t, b))
			case "higher sequence", "rotation and revocation":
				b := f.bundle(3, repair)
				if mode == "rotation and revocation" {
					previous := f.roots
					f.rotate()
					b = f.bundle(3, repair, initial.Highest.Digest)
					b.Roots = []upgrader.Envelope{f.sign(f.root, append(previous, f.roots...))}
				}
				f.write("release.json", updateJSON(t, b))
				f.cache(repair)
				want = repair
			}
			e := run(t.Context(), []string{"update", "--v2"}, nil, io.Discard, io.Discard)
			st := f.load()
			got, err := f.store.Digest()
			checkUpdate(t, err)
			if got != updateDigest(want) || st.Current.Digest != got {
				t.Fatal("installed unexpected image", mode, e)
			}
			if got == initial.Current.Digest {
				if e == nil || st.RollbackFloor != 1 {
					t.Fatal("untrusted resume allowed")
				}
			} else {
				checkUpdate(t, e)
				if st.Journal.Phase != upgrader.Committed || st.MaxSeenSeq != st.RollbackFloor {
					t.Fatal("not committed")
				}
			}
			if mode == "resume" && st.Journal.Attempt != initial.Journal.Attempt {
				t.Fatal("replaced exact transaction")
			}
			if strings.Contains(mode, "revocation") && !slices.Contains(st.Revoked, initial.Highest.Digest) {
				t.Fatal("revocation not persisted")
			}
			if strings.Contains(mode, "rotation") && st.TrustedRootVersion != 2 {
				t.Fatal("rotation not persisted")
			}
		})
	}
}

func TestManagedDaemonRefusesSelfUpdate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("user-only updater")
	}
	const marker = "HBX_TEST_MANAGED_DAEMON"
	if os.Getenv(marker) == "1" {
		a := app{out: io.Discard, errout: io.Discard}
		for _, args := range [][]string{{"update", "--daemon"}, {"update", "--daemon", "--rollback"}, {"update", "--daemon", "--force-active"}} {
			if e := a.dispatch(t.Context(), args); e == nil || !strings.Contains(e.Error(), "stable updater outside") {
				t.Fatal(args, e)
			}
		}
		return
	}
	home, e := filepath.EvalSymlinks(t.TempDir())
	checkUpdate(t, e)
	dir := filepath.Join(home, ".hbx", "upgrader", "daemon")
	checkUpdate(t, os.MkdirAll(dir, 0700))
	self, e := os.Executable()
	checkUpdate(t, e)
	exe, e := os.ReadFile(self)
	checkUpdate(t, e)
	path := filepath.Join(dir, "hbx")
	checkUpdate(t, os.WriteFile(path, exe, 0700))
	cmd := exec.CommandContext(t.Context(), path, "-test.run=^TestManagedDaemonRefusesSelfUpdate$")
	cmd.Env = append(os.Environ(), "HOME="+home, marker+"=1", "HBX_CONFIG=")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
}

// The malformed initial receipt makes the trial fail deterministically.
// This child then ignores stdin EOF and stays alive until reaped.
func TestStalledTrialChild(t *testing.T) {
	if os.Getenv(childNonce) == "" {
		return
	}
	fmt.Fprintln(os.Stdout, "invalid receipt")
	_, _ = io.Copy(io.Discard, os.Stdin)
	<-time.After(time.Minute) // failsafe for an interrupted test runner
}

func TestRecoverReapsHungCandidate(t *testing.T) {
	self, e := os.Executable()
	checkUpdate(t, e)
	old, e := os.ReadFile(self)
	checkUpdate(t, e)
	candidate := []byte("#!/bin/sh\nexec \"$1\" -test.run=^TestStalledTrialChild$\n")
	f := pendingUpdate(t, true, old, candidate)
	lock, e := f.store.Lock()
	checkUpdate(t, e)
	defer lock.Close()
	st := f.load()
	checkUpdate(t, f.store.Switch(&st, upgrader.SystemClock, time.Now()))
	w := supervisor{s: f.store, args: []string{self}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	defer func() { _ = w.child.stopOrKill() }()
	if e = w.trial(ctx, &st); !errors.Is(e, upgrader.ErrUnhealthy) {
		t.Fatalf("hung trial: %v", e)
	}
	failed := w.child
	failed.stopGrace = 10 * time.Millisecond
	if !errors.Is(failed.stop(), upgrader.ErrRecovery) || !failed.alive() {
		t.Fatal("graceful stop escalated")
	}
	// Restore the actual test executable and use the local control and relay
	// fixture for five accepted heartbeats from the previous generation.
	w.args = []string{"-test.run=^TestOnlyAcceptedHeartbeatReported$"}
	checkUpdate(t, w.recover(ctx, &st))
	if failed.alive() || !w.child.alive() || w.child == failed || w.child.trial {
		t.Fatal("incorrect child lifecycle")
	}
	disk := f.load()
	digest, e := f.store.Digest()
	checkUpdate(t, e)
	if disk.Journal.Phase != upgrader.RolledBack || digest != disk.Journal.Previous.Digest || digest != updateDigest(old) ||
		!slices.Contains(disk.Frozen, updateDigest(candidate)) || disk.RollbackFloor != 1 || disk.MaxSeenSeq != 2 {
		t.Fatal("failed to restore exact previous image and quarantine candidate")
	}
}
