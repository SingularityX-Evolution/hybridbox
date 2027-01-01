package onboarding

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Attempt struct {
	Server         string `json:"server"`
	SessionID      string `json:"session_id"`
	AttemptID      string `json:"attempt_id"`
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	CSR            string `json:"csr"`
	PrivateKey     string `json:"private_key"`
	ReleaseVersion string `json:"release_version"`
	ReleaseKey     string `json:"release_key"`
	ControlCAHash  string `json:"control_ca_hash"`
	ControlURL     string `json:"control_url"`
	NeedsApproval  bool   `json:"needs_approval,omitempty"`
}

type Installation struct {
	Version      string              `json:"version"`
	Server       string              `json:"server"`
	NodeID       string              `json:"node_id"`
	ReleaseDir   string              `json:"release_dir"`
	Program      string              `json:"program"`
	Arguments    []string            `json:"arguments"`
	ServiceLabel string              `json:"service_label"`
	ServicePath  string              `json:"service_path"`
	Limits       protocol.NodeLimits `json:"limits"`
}

func DefaultStateDir() (string, error) {
	h, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	current := filepath.Join(h, ".hbx-node")
	if _, err := os.Lstat(current); !errors.Is(err, os.ErrNotExist) {
		return current, err
	}
	// Probe only. A running service and its VM sockets must keep their paths.
	legacy := filepath.Join(h, ".sbx-node")
	if st, err := os.Lstat(legacy); err == nil && st.IsDir() {
		for _, name := range []string{"installation.json", "node.json"} {
			if marker, err := os.Lstat(filepath.Join(legacy, name)); err == nil && marker.Mode().IsRegular() {
				return legacy, nil
			}
		}
	}
	return current, nil
}
func privateDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("node directory must be private (0700) and not a symlink: %s", path)
	}
	return nil
}
func Lock(state string) (func(), error) {
	if e := privateDir(state); e != nil {
		return nil, e
	}
	return lockStateFile(filepath.Join(state, "connect.lock"), "another node connect or service operation is active")
}

func lockStateFile(path, busy string) (func(), error) {
	if st, e := os.Lstat(path); e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0) {
		return nil, errors.New("invalid node installation lock")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New(busy)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func readPrivate(path string, out any) error {
	path, e := metadataPath(path)
	if e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1<<20 {
		return errors.New("node state must be a private regular file under 1 MiB")
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return errors.New("invalid private node state")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("invalid trailing node state")
	}
	return nil
}
func atomicFile(path string, data []byte, mode os.FileMode) error {
	if st, e := os.Lstat(path); e == nil && !st.Mode().IsRegular() {
		return errors.New("refusing to replace a non-regular node file")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e := privateDir(filepath.Dir(path)); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".node-write-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func savePrivate(path string, v any) error {
	path, e := metadataPath(path)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return atomicFile(path, append(b, '\n'), 0600)
}
func keyFromAttempt(a Attempt) (ed25519.PrivateKey, error) {
	p, rest := pem.Decode([]byte(a.PrivateKey))
	if p == nil || len(rest) != 0 || p.Type != "PRIVATE KEY" {
		return nil, errors.New("invalid persisted enrollment key")
	}
	v, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return nil, errors.New("invalid persisted enrollment key")
	}
	key, ok := v.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("enrollment key must be Ed25519")
	}
	return key, nil
}
func newAttempt(server, pair, name, host string, b Bootstrap, r Release) (Attempt, error) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return Attempt{}, e
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return Attempt{}, e
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return Attempt{}, e
	}
	digest := sha256.Sum256([]byte(b.CA))
	return Attempt{NeedsApproval: true, Server: server, SessionID: pair, AttemptID: protocol.NewID("attempt"), Name: name, Hostname: host, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), ReleaseVersion: r.Version, ReleaseKey: b.Release.PublicKey, ControlCAHash: hex.EncodeToString(digest[:]), ControlURL: b.ControlURL}, nil
}
func checkPinned(a Attempt, b Bootstrap, r Release) error {
	digest := sha256.Sum256([]byte(b.CA))
	if a.ReleaseKey != b.Release.PublicKey || a.ControlCAHash != hex.EncodeToString(digest[:]) || a.ControlURL != b.ControlURL {
		return errors.New("node trust configuration changed; preserve identity and have an administrator verify the new trust configuration")
	}
	if a.ReleaseVersion != r.Version {
		return errors.New("release changed during enrollment; the original pinned release is required to resume")
	}
	return nil
}
func saveIdentity(state string, a Attempt, b Bootstrap, en protocol.EnrollmentResponse) error {
	existing, readErr := client.Load(filepath.Join(state, "node.json"))
	if readErr == nil && existing.NodeID != en.Node.ID {
		return errors.New("reapproval cannot replace an existing NodeID; preserve VM associations")
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if !protocol.ValidID(en.Node.ID) || !protocol.ValidID(en.Node.Project) || en.CA != b.CA || en.GrantPublicKey != b.GrantPublicKey {
		return errors.New("enrollment returned inconsistent node trust")
	}
	key, e := keyFromAttempt(a)
	if e != nil {
		return e
	}
	block, _ := pem.Decode([]byte(en.Certificate))
	if block == nil {
		return errors.New("device certificate is invalid")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil || cert.Subject.CommonName != en.Node.ID {
		return errors.New("device certificate is invalid or belongs to another node")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return errors.New("device certificate does not match local identity")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(b.CA)) {
		return errors.New("bootstrap control CA is invalid")
	}
	if _, e = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return errors.New("device certificate does not verify against pinned CA")
	}
	cfg := client.Config{URL: b.ControlURL, NodeID: en.Node.ID, Project: en.Node.Project, CAFile: filepath.Join(state, "ca.pem"), CertFile: filepath.Join(state, "device.pem"), KeyFile: filepath.Join(state, "device-key.pem")}
	for path, data := range map[string]string{cfg.CAFile: b.CA, cfg.CertFile: en.Certificate, cfg.KeyFile: a.PrivateKey, filepath.Join(state, "grant-public-key"): en.GrantPublicKey} {
		if existing, e := os.ReadFile(path); e == nil && path == cfg.KeyFile && string(existing) != data {
			return errors.New("refusing to overwrite another device key")
		}
		if e = atomicFile(path, []byte(data), 0600); e != nil {
			return e
		}
	}
	// node.json is the final commit marker. Partial previous writes are safe to
	// repeat because the private attempt already pins the exact CSR and result.
	return client.Save(filepath.Join(state, "node.json"), cfg)
}
