package upgrader

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

var epoch = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
var platform = Target{"hybridbox", "stable", "user", "daemon", "darwin", "arm64"}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func encode(t *testing.T, v any) []byte { t.Helper(); b, e := json.Marshal(v); must(t, e); return b }

type signer []ed25519.PrivateKey
type authority struct {
	pin                         Root
	root, user, admin, security signer
}

func makeAuthority(t *testing.T, version uint64) authority {
	t.Helper()
	makeKeys := func(n int) (Keys, signer) {
		k := Keys{Threshold: n}
		var keys signer
		for range 3 {
			pub, priv, e := ed25519.GenerateKey(rand.Reader)
			must(t, e)
			k.Public = append(k.Public, hex.EncodeToString(pub))
			keys = append(keys, priv)
		}
		return k, keys
	}
	a := authority{pin: Root{Type: "root-v2", Version: version, Expires: epoch.Add(24 * time.Hour)}}
	a.pin.Root, a.root = makeKeys(2)
	a.pin.User, a.user = makeKeys(1)
	a.pin.Privileged, a.admin = makeKeys(2)
	a.pin.Security, a.security = makeKeys(2)
	return a
}
func signed(t *testing.T, payload any, keys ...ed25519.PrivateKey) Envelope {
	b := encode(t, payload)
	env := Envelope{Signed: b}
	for _, priv := range keys {
		id := sum(priv.Public().(ed25519.PublicKey))
		sig := ed25519.Sign(priv, append([]byte("hybridbox-update-v2\x00"), b...))
		env.Signatures = append(env.Signatures, Signature{id, hex.EncodeToString(sig)})
	}
	return env
}
func (a authority) manifest(seq uint64, data string) Manifest {
	return Manifest{Header: Header{"targets-v2", a.pin.Version, platform, seq, epoch, epoch.Add(time.Hour)},
		Version: "v1.2.3", Revision: strings.Repeat("a", 40), StateFormat: Format,
		Assets: []Asset{{"daemon-darwin-arm64", "raw", int64(len(data)), sum([]byte(data))}}}
}
func (a authority) bundle(t *testing.T, m Manifest) Bundle {
	env := signed(t, m, a.user[0])
	h := m.Header
	h.Type = "security-v2"
	sec := Advisory{Header: h, TargetsDigest: sum(env.Signed), Revoked: []string{}}
	return Bundle{[]Envelope{}, env, signed(t, sec, a.security[:2]...)}
}

func TestRootThresholdAndRotation(t *testing.T) {
	first, second := makeAuthority(t, 1), makeAuthority(t, 2)
	b := second.bundle(t, second.manifest(3, "new"))
	check := func(ok bool) {
		t.Helper()
		r, _, _, e := Verify(encode(t, b), first.pin, platform, epoch)
		if (e == nil) != ok || ok && r.Version != 2 {
			t.Fatalf("verification %v, expected accepted=%v", e, ok)
		}
	}
	both := append(first.root[:2:2], second.root[:2]...)
	b.Roots = []Envelope{signed(t, second.pin, both...)}
	check(true)
	b.Roots[0] = signed(t, second.pin, both[1:]...)
	check(false)
	b.Roots[0] = signed(t, second.pin, both[:3]...)
	check(false)
	b.Roots[0] = signed(t, second.pin, first.root[0], first.root[0], second.root[0], second.root[1])
	check(false)
	second.pin.Version = 3
	b = second.bundle(t, second.manifest(4, "next"))
	b.Roots = []Envelope{signed(t, second.pin, both...)}
	check(false)
	fake := first.pin
	fake.User = fake.Root
	if fake.valid() {
		t.Fatal("shared role key accepted")
	}
}

func TestSignedMetadataAndRoleBoundaries(t *testing.T) {
	a := makeAuthority(t, 1)
	check := func(b Bundle, target Target, now time.Time, ok bool) {
		t.Helper()
		_, _, _, e := Verify(encode(t, b), a.pin, target, now)
		if (e == nil) != ok {
			t.Fatalf("verification %v, expected accepted=%v", e, ok)
		}
	}
	m := a.manifest(11, "new")
	b := a.bundle(t, m)
	check(b, platform, epoch, true)
	check(b, platform, m.Expires, false)
	check(b, platform, epoch.Add(-time.Second), false)
	b.Security.Signatures = b.Security.Signatures[:1]
	check(b, platform, epoch, false)
	b.Security = a.bundle(t, a.manifest(11, "different")).Security
	check(b, platform, epoch, false)
	for _, bad := range []func(*Manifest){
		func(m *Manifest) { m.Target.Channel = "beta" }, func(m *Manifest) { m.Target.Role = "cli" },
		func(m *Manifest) { m.Target.Product = "other" }, func(m *Manifest) { m.Target.OS = "linux" },
		func(m *Manifest) { m.Target.Arch = "amd64" }, func(m *Manifest) { m.Target.Scope = "root" },
		func(m *Manifest) { m.Version = "v2" }, func(m *Manifest) { m.Revision = "dev" },
		func(m *Manifest) { m.Assets[0].Size = 0 }, func(m *Manifest) { m.Assets[0].Digest = "bad" },
		func(m *Manifest) { m.Assets[0].Name = "../hbx" }, func(m *Manifest) { m.Assets = append(m.Assets, m.Assets[0]) },
		func(m *Manifest) { m.StateFormat = 3 }, func(m *Manifest) { m.Seq = 0 },
	} {
		m := a.manifest(11, "new")
		bad(&m)
		check(a.bundle(t, m), platform, epoch, false)
	}
	m.Target.Scope = "root"
	b = a.bundle(t, m)
	check(b, m.Target, epoch, false)
	b.Targets = signed(t, m, a.admin[0])
	check(b, m.Target, epoch, false)
	b.Targets = signed(t, m, a.admin[:2]...)
	check(b, m.Target, epoch, true)
}

func TestStrictJSON(t *testing.T) {
	for _, bad := range []string{
		`{"seq":1,"seq":2}`, `{"seq":1,"\u0073eq":2}`, `{"Seq":1}`, `{"unknown":2}`,
		`{"seq":2}junk`, `{"seq":2}{}`, `{"seq":null}`, strings.Repeat("[", 18) + strings.Repeat("]", 18),
		strings.Repeat(" ", maxMetadata) + "{}",
	} {
		var dst Release
		if strict([]byte(bad), &dst) == nil {
			t.Fatal("ambiguous metadata accepted")
		}
	}
}

func privateStore(t *testing.T) *StateStore {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	must(t, e)
	if runtime.GOOS == "windows" {
		dir = filepath.Join(dir, "store")
		must(t, client.EnsurePrivateDir(dir))
	} else {
		must(t, os.Chmod(dir, 0700))
	}
	s, e := Open(dir)
	must(t, e)
	t.Cleanup(func() { s.Close() })
	return s
}
func enrolled(t *testing.T) (*StateStore, State, authority) {
	t.Helper()
	s := privateStore(t)
	a := makeAuthority(t, 1)
	b := a.bundle(t, a.manifest(10, "old"))
	raw := encode(t, Enrollment{a.pin, platform, "https://release.example", encode(t, b)})
	must(t, s.atomic("enroll.json", raw))
	must(t, s.atomic(live, []byte("old")))
	if s.Enroll(sum([]byte("untrusted")), platform, epoch) == nil {
		t.Fatal("trusted unexpected document")
	}
	must(t, s.Enroll(sum(raw), platform, epoch))
	st, e := s.Load()
	must(t, e)
	return s, st, a
}
func TestStateFailsClosed(t *testing.T) {
	s, _, _ := enrolled(t)
	lock, e := s.Lock()
	must(t, e)
	if other, e := s.Lock(); e == nil {
		other.Close()
		t.Fatal("lock not exclusive")
	}
	lock.Close()
	b, e := s.read("ledger.json")
	must(t, e)
	if runtime.GOOS != "windows" {
		fi, e := os.Stat(filepath.Join(s.dir, "ledger.json"))
		must(t, e)
		if fi.Mode().Perm() != 0600 {
			t.Fatal(fi.Mode())
		}
	}
	must(t, s.atomic("ledger.json", bytes.Replace(b, []byte("v1.2.3"), []byte("v9.9.9"), 1)))
	if _, e = s.Load(); !errors.Is(e, ErrRecovery) {
		t.Fatal("edited ledger trusted")
	}
	must(t, s.remove("ledger.json"))
	if _, e = s.Load(); !errors.Is(e, ErrRecovery) {
		t.Fatal("missing ledger trusted")
	}
	enrollment, e := s.read("enroll.json")
	must(t, e)
	if s.Enroll(sum(enrollment), platform, epoch) == nil {
		t.Fatal("silently reinitialized")
	}
}
func TestMonotonicPlanAndResume(t *testing.T) {
	s, st, a := enrolled(t)
	next := makeAuthority(t, 2)
	m := next.manifest(12, "candidate")
	m.Version = "v1.2.4"
	b := next.bundle(t, m)
	b.Roots = []Envelope{signed(t, next.pin, append(a.root[:2:2], next.root[:2]...)...)}
	raw := encode(t, b)
	_, e := s.plan(&st, raw, epoch, false)
	must(t, e)
	st, e = s.Load()
	must(t, e)
	if st.TrustedRootVersion != 2 || st.MaxSeenSeq != 12 || st.RollbackFloor != 10 {
		t.Fatal("watermarks")
	}
	_, e = s.plan(&st, raw, epoch, false)
	must(t, e)
	for _, r := range []Release{
		next.manifest(9, "lower").release(), next.manifest(11, "older").release(),
		next.manifest(12, "different").release(), next.manifest(13, "lower-version").release(),
	} {
		if st.accept(r) == nil {
			t.Fatal("accepted downgrade/replay", r)
		}
	}
	if _, e = s.plan(&st, raw, epoch.Add(-time.Second), false); e == nil {
		t.Fatal("accepted clock rollback")
	}
	if _, e = s.plan(&st, encode(t, a.bundle(t, a.manifest(14, "untrusted"))), epoch, false); e == nil {
		t.Fatal("retired keys accepted")
	}
}
