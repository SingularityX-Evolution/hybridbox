package macvz

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/bds"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/warmpool"
)

func localitySandbox(t *testing.T, s protocol.Sandbox, volume bool) protocol.Sandbox {
	t.Helper()
	p := protocol.LocalityProfile{ID: "region", Project: s.Project, Version: 1, Country: "GB", Locale: "en_GB.UTF-8", Timezone: "Europe/London", EgressProfileID: "egp-region", EgressNodeID: "relay", IPv6Deny: true, DNSMode: "remote-doh"}
	s.NetworkPolicy = &protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressNodeID: p.EgressNodeID, EgressProfileID: p.EgressProfileID}
	if volume {
		s.VolumeID, s.VolumeWriterEpoch = protocol.NewID("vol"), 1
		c, err := protocol.NewCapsuleBinding(protocol.Volume{ID: s.VolumeID, Project: s.Project}, p)
		if err != nil {
			t.Fatal(err)
		}
		s.Capsule = &c
	}
	return s
}

// Execute both generated shell commands against a disposable filesystem.
// Synthetic kernel files stand in for procfs; no host sysctl is touched.
func guestScript(t *testing.T, r record, boot bool, root string) error {
	t.Helper()
	command, err := r.localityCommand(boot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(command, "/bin/sh -eu -c ") || strings.Contains(command, "python3") ||
		strings.Contains(command, r.Sandbox.NetworkPolicy.Locality.Timezone) || strings.Count(command, "\ncd /\n") != 1 {
		t.Fatal("unexpected guest command or unencoded profile")
	}
	command = strings.Replace(command, "\ncd /\n", "\ncd .\n", 1)
	command = strings.Replace(command, "\nowner=0\n", "\nowner=$(id -u)\n", 1)
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", command)
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if len(output) != 0 {
		t.Errorf("unexpected probe output: %s", output)
	}
	return err
}

func TestLocalityGuestColdBoot(t *testing.T) {
	for _, volume := range []bool{false, true} {
		a, _, s := fixture(t)
		defer a.Close()
		r := record{Sandbox: localitySandbox(t, s, volume)}
		root := t.TempDir()
		put := func(path, data string) {
			path = filepath.Join(root, path)
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(data), 0644); err != nil {
				t.Fatal(err)
			}
		}
		read := func(path string) string {
			raw, err := os.ReadFile(filepath.Join(root, path))
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		const rule = "L+ /etc/default/locale - - - - ../locale.conf\n"
		put("usr/lib/tmpfiles.d/debian.conf", "# keep\n"+rule)
		put("etc/locale.conf", "LANG=C\n")
		put("etc/default/other", "")
		if err := os.Symlink("../locale.conf", filepath.Join(root, "etc/default/locale")); err != nil {
			t.Fatal(err)
		}
		put("etc/environment", "keep")
		put("usr/share/zoneinfo/Europe/London", "zone")
		put("proc/sys/kernel/hostname", "initial")
		const conf = "proc/sys/net/ipv6/conf/"
		for _, n := range []string{"default", "all", "lo"} {
			put(conf+n+"/disable_ipv6", "1\n")
		}
		put(conf+"default/disable_ipv6", "0\n")
		if err := guestScript(t, r, true, root); err != nil {
			t.Fatal("bootstrap", err)
		}
		r.LocalityInitialized = true
		put("etc/hybridbox/sandbox-id", s.ID)
		if got := read("etc/tmpfiles.d/debian.conf"); got != "# keep\n"+strings.Replace(rule, "L+", "L", 1) || read("etc/environment") != "keep" {
			t.Fatal("guest setup changed unrelated rules")
		}
		if c := r.Sandbox.Capsule; c != nil {
			files, _ := c.Files()
			for path, want := range files {
				if read(path) != want {
					t.Fatalf("wrong contents of %s", path)
				}
			}
			put("proc/sys/kernel/hostname", "reset")
		}
		if err := guestScript(t, r, true, root); err != nil {
			t.Fatal("cold start", err)
		}
		if err := guestScript(t, r, false, root); err != nil {
			t.Fatal("inspection", err)
		}
		for _, file := range []string{"etc/timezone", "etc/default/locale", "etc/hybridbox/locality.json", conf + "lo/disable_ipv6", "etc/tmpfiles.d/debian.conf"} {
			orig := read(file)
			put(file, rule)
			if guestScript(t, r, false, root) == nil {
				t.Fatal("accepted drift", file)
			}
			put(file, orig)
		}
		put(conf+"all/disable_ipv6", "0\n")
		if guestScript(t, r, false, root) == nil || read(conf+"all/disable_ipv6") != "0\n" {
			t.Fatal("inspection accepted or repaired IPv6 drift")
		}
		put(conf+"all/disable_ipv6", "1\n")
		locale := filepath.Join(root, "etc/default/locale")
		if err := os.Chmod(locale, 0664); err != nil {
			t.Fatal(err)
		}
		if guestScript(t, r, false, root) == nil {
			t.Fatal("accepted group-writable locale")
		}
		if err := os.Chmod(locale, 0644); err != nil {
			t.Fatal(err)
		}
		if volume {
			put("etc/hosts", "changed")
			if guestScript(t, r, true, root) == nil || read("etc/hosts") != "changed" {
				t.Fatal("cold boot repaired a modified identity")
			}
		}
	}
}

func TestLocalityGuestDebianSlim(t *testing.T) {
	a, _, s := fixture(t)
	defer a.Close()
	r := record{Sandbox: localitySandbox(t, s, false)}
	root := t.TempDir()
	for _, path := range []string{"usr/share/zoneinfo/Europe/London", "etc/environment", "proc/sys/net/ipv6/conf/default/disable_ipv6", "proc/sys/net/ipv6/conf/all/disable_ipv6"} {
		name := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("fixture"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, boot := range []bool{true, false} {
		if err := guestScript(t, r, boot, root); err != nil {
			t.Fatal(err)
		}
		r.LocalityInitialized = true
	}
	for name, want := range r.Sandbox.NetworkPolicy.Locality.LocaleFiles() {
		if got, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(got) != want {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"etc/localtime", "etc/locale.conf"} {
		path := filepath.Join(root, name)
		target, err := os.Readlink(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("wrong", path); err != nil {
			t.Fatal(err)
		}
		if guestScript(t, r, false, root) == nil {
			t.Fatal("accepted incorrect symlink", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	r.Sandbox.NetworkPolicy.Locality.Timezone = "Europe/London'; exit 0; #"
	for _, boot := range []bool{true, false} {
		if command, err := r.localityCommand(boot); err == nil || command != "" {
			t.Fatal("accepted invalid timezone")
		}
	}
}

func TestLocalityColdIsolation(t *testing.T) {
	a, _, s := fixture(t)
	defer a.Close()
	for _, volume := range []bool{false, true} {
		b := localitySandbox(t, s, volume)
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		if warmpool.Eligible(b) {
			t.Fatal("eligible for warm pool")
		}
		if _, ok, err := a.ClaimWarmVM(t.Context(), b); ok || err != nil {
			t.Fatal("warm claim")
		}
		if (record{Sandbox: b, Blank: true}).checkLocality() == nil {
			t.Fatal("blank allowed")
		}
		for _, mutate := range []func(*protocol.Sandbox){
			func(s *protocol.Sandbox) { s.TrustedLab = true },
			func(s *protocol.Sandbox) { s.NetworkPolicy.AllowPublicInternet = true },
			func(s *protocol.Sandbox) { s.NetworkPolicy.PreferVsock = true },
			func(s *protocol.Sandbox) { s.NetworkPolicy.EgressMode = protocol.EgressModeHost },
			func(s *protocol.Sandbox) { s.NetworkPolicy.Locality.IPv6Deny = false },
			func(s *protocol.Sandbox) { s.VolumeID = protocol.NewID("vol"); s.Capsule = nil },
		} {
			b := localitySandbox(t, s, volume)
			mutate(&b)
			if (record{Sandbox: b}).checkLocality() == nil {
				t.Fatal("unsafe locality accepted")
			}
		}
	}
}

type localityRunner struct {
	*nativeRunner
	reject bool
}

func (r *localityRunner) Run(ctx context.Context, env []string, input []byte, name string, args ...string) ([]byte, error) {
	if r.reject && name == "ssh" && strings.Contains(args[len(args)-1], "hbx-locality") {
		return nil, errors.New("probe rejected")
	}
	return r.nativeRunner.Run(ctx, env, input, name, args...)
}

func TestLocalityVZLifecycle(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("Apple silicon adapter")
	}
	for _, volume := range []bool{false, true} {
		a, f, s := fixture(t)
		defer a.Close()
		runner := &localityRunner{nativeRunner: &nativeRunner{fakeRunner: f}}
		a.run = runner
		a.cow.Store(protocol.CoWModeReflink)
		s = localitySandbox(t, s, volume)
		ctx := t.Context()
		backend := bds.NewMemoryBackend()
		for epoch := uint64(1); epoch <= 2; epoch++ {
			launch := ctx
			var disk *mockVolume
			if volume {
				s.VolumeWriterEpoch = epoch
				engine, err := bds.Open(ctx, bds.Options{Backend: backend, VolumeID: s.VolumeID, WriterEpoch: epoch, Size: 1 << 30, Directory: t.TempDir(), Create: epoch == 1, Fence: bds.NewLeaseFence(epoch, time.Minute), AutoSeal: true})
				if err != nil {
					t.Fatal(err)
				}
				disk = &mockVolume{Volume: engine}
				launch = WithVolume(ctx, ctx, s, func() (RemoteSession, error) { return disk, nil })
			}
			start := a.Create
			if epoch == 2 {
				start = a.Start
			}
			state, err := start(launch, s)
			if err != nil || !state.Ready {
				t.Fatal("start", state, err)
			}
			r, err := a.read(s.ID)
			if err != nil || !r.LocalityInitialized || r.SourceLabel != "" || a.CheckLocality(s) != nil {
				t.Fatal("lost locality", err)
			}
			changed := s
			changed.NetworkPolicy = nil
			changed.Capsule = nil
			if a.CheckLocality(changed) == nil {
				t.Fatal("running downgrade")
			}
			policy, err := os.ReadFile(filepath.Join(r.Dir, "network.sb"))
			if err != nil || !strings.Contains(string(policy), "(deny network*)") {
				t.Fatal("no host restriction")
			}
			template, err := os.ReadFile(filepath.Join(r.Dir, "lima.yaml"))
			if err != nil || !strings.Contains(string(template), "hbx-locality") {
				t.Fatal("missing guest provisioning")
			}
			if volume && (!strings.Contains(runner.mount, "/dev/vdb") || strings.Contains(string(template), "additionalDisks") || *r.Sandbox.Capsule != *s.Capsule) {
				t.Fatal("wrong volume layout or identity")
			}
			runner.reject = true
			if st, err := a.Inspect(ctx, s.ID); err != nil || st.Ready {
				t.Fatal("drift reported ready")
			}
			runner.reject = false
			if _, err := a.Stop(ctx, s.ID, false); err != nil || volume && !disk.sealed {
				t.Fatal("stop", err)
			}
		}
	}
}
