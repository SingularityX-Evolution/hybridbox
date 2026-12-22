package snapshot

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const (
	DEKSize            = 32
	KEKSize            = 32
	chunkMagic         = "HBXC"
	chunkFormatVersion = byte(1)
	chunkFlagGzip      = byte(1)
	chunkHeaderLen     = 6
	chunkNonceLen      = 12
	maxKEKFileBytes    = 64 << 10
	maxAncestors       = 128
)

var validKeyID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// KEKRing holds versioned 256-bit key-encryption keys for envelope wrapping
// and key rotation, plus a stable scope key for project-isolated chunk paths.
type KEKRing struct {
	activeID string
	keys     map[string][]byte
	scopeKey []byte
}

type kekFileFormat struct {
	ActiveKeyID string            `json:"active_key_id"`
	Keys        map[string]string `json:"keys"`
	ScopeKey    string            `json:"scope_key,omitempty"`
}

// LoadKEKRing loads a private KEK file using client.ReadPrivateFile so symlinks,
// group/world permissions, and oversized files fail closed without echoing secrets.
func LoadKEKRing(path string) (*KEKRing, error) {
	raw, err := client.ReadPrivateFile(path, maxKEKFileBytes)
	if err != nil {
		if errors.Is(err, client.ErrNotPrivateFile) || errors.Is(err, client.ErrPrivateFileTooLarge) {
			return nil, errors.New("snapshot KEK file must be a private regular file")
		}
		return nil, fmt.Errorf("read snapshot KEK file: %w", err)
	}
	return ParseKEKRing(raw)
}

// ParseKEKRing parses either a JSON keyring (supporting rotation) or a single
// 32-byte key encoded as 64-character hex or standard/raw base64.
func ParseKEKRing(raw []byte) (*KEKRing, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("snapshot KEK file is empty")
	}
	if trimmed[0] == '{' {
		var spec kekFileFormat
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&spec); err != nil {
			return nil, errors.New("invalid snapshot KEK configuration format")
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, errors.New("invalid trailing snapshot KEK data")
		}
		if !validKeyID.MatchString(spec.ActiveKeyID) || len(spec.Keys) == 0 {
			return nil, errors.New("snapshot KEK configuration requires active_key_id and keys")
		}
		keys := make(map[string][]byte, len(spec.Keys))
		ids := make([]string, 0, len(spec.Keys))
		for id, encoded := range spec.Keys {
			if !validKeyID.MatchString(id) {
				return nil, errors.New("invalid snapshot KEK identifier")
			}
			k, err := decode32ByteKey(encoded)
			if err != nil {
				return nil, errors.New("invalid snapshot KEK material")
			}
			keys[id] = k
			ids = append(ids, id)
		}
		if _, ok := keys[spec.ActiveKeyID]; !ok {
			return nil, errors.New("active snapshot KEK identifier not found in keyring")
		}
		slices.Sort(ids)
		var scopeKey []byte
		if spec.ScopeKey != "" {
			var err error
			scopeKey, err = decode32ByteKey(spec.ScopeKey)
			if err != nil {
				return nil, errors.New("invalid snapshot scope key material")
			}
		} else {
			mac := hmac.New(sha256.New, keys[ids[0]])
			_, _ = mac.Write([]byte("hybridbox-snapshot-scope-key-v1"))
			scopeKey = mac.Sum(nil)
		}
		return &KEKRing{activeID: spec.ActiveKeyID, keys: keys, scopeKey: scopeKey}, nil
	}

	k, err := decode32ByteKey(string(trimmed))
	if err != nil {
		return nil, errors.New("invalid snapshot KEK material")
	}
	mac := hmac.New(sha256.New, k)
	_, _ = mac.Write([]byte("hybridbox-snapshot-scope-key-v1"))
	return &KEKRing{
		activeID: "k1",
		keys:     map[string][]byte{"k1": k},
		scopeKey: mac.Sum(nil),
	}, nil
}

func decode32ByteKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == KEKSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == KEKSize {
			return b, nil
		}
	}
	return nil, errors.New("key must decode to 32 bytes")
}

// ActiveKeyID returns the identifier of the active wrapping key.
func (r *KEKRing) ActiveKeyID() string { return r.activeID }

// ProjectScopeHMAC returns a deterministic, project-isolated hex scope tag
// so different projects never share chunk keys or leak deduplication probes.
func (r *KEKRing) ProjectScopeHMAC(projectID string) string {
	mac := hmac.New(sha256.New, r.scopeKey)
	_, _ = mac.Write([]byte("project:"))
	_, _ = mac.Write([]byte(projectID))
	return hex.EncodeToString(mac.Sum(nil))
}

// DeriveSigningKey derives an internal HMAC key for a named control domain
// without exposing raw KEK material.
func (r *KEKRing) DeriveSigningKey(domain string) []byte {
	mac := hmac.New(sha256.New, r.scopeKey)
	_, _ = mac.Write([]byte("domain:"))
	_, _ = mac.Write([]byte(domain))
	return mac.Sum(nil)
}

// GenerateDEK returns a fresh cryptographically random 32-byte data encryption key.
func GenerateDEK() ([]byte, error) {
	key := make([]byte, DEKSize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// DEKBundle holds a snapshot's primary DEK and any ancestor DEKs needed to
// decrypt reused chunks inherited from parent snapshots even after parent deletion.
type DEKBundle struct {
	Primary   []byte            `json:"primary"`
	Ancestors map[string][]byte `json:"ancestors,omitempty"`
}

// KeyFor returns the 32-byte DEK for originSnapshotID within this snapshot.
func (b DEKBundle) KeyFor(snapshotID, originSnapshotID string) ([]byte, error) {
	if originSnapshotID == "" || originSnapshotID == snapshotID {
		if len(b.Primary) != DEKSize {
			return nil, errors.New("invalid primary snapshot DEK")
		}
		return b.Primary, nil
	}
	k := b.Ancestors[originSnapshotID]
	if len(k) != DEKSize {
		return nil, errors.New("missing ancestor snapshot DEK")
	}
	return k, nil
}

func (b DEKBundle) validate() error {
	if len(b.Primary) != DEKSize {
		return errors.New("invalid primary snapshot DEK")
	}
	if len(b.Ancestors) > maxAncestors {
		return errors.New("snapshot ancestor key chain exceeds limit")
	}
	for id, k := range b.Ancestors {
		if !protocol.ValidID(id) || len(k) != DEKSize {
			return errors.New("invalid ancestor snapshot DEK")
		}
	}
	return nil
}

type dekWireBundle struct {
	Primary   string            `json:"primary"`
	Ancestors map[string]string `json:"ancestors,omitempty"`
}

func dekAAD(projectID, snapshotID, keyID string) []byte {
	return []byte("hybridbox-dek-v1\x00" + projectID + "\x00" + snapshotID + "\x00" + keyID)
}

// WrapDEKBundle encrypts a DEKBundle under the active KEK bound to projectID and snapshotID.
func (r *KEKRing) WrapDEKBundle(projectID, snapshotID string, bundle DEKBundle) (string, error) {
	if err := bundle.validate(); err != nil {
		return "", err
	}
	kek := r.keys[r.activeID]
	if len(kek) != KEKSize {
		return "", errors.New("active snapshot KEK unavailable")
	}
	wire := dekWireBundle{
		Primary: base64.RawStdEncoding.EncodeToString(bundle.Primary),
	}
	if len(bundle.Ancestors) > 0 {
		wire.Ancestors = make(map[string]string, len(bundle.Ancestors))
		for id, k := range bundle.Ancestors {
			wire.Ancestors[id] = base64.RawStdEncoding.EncodeToString(k)
		}
	}
	plain, err := json.Marshal(wire)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, dekAAD(projectID, snapshotID, r.activeID))
	return "v1." + r.activeID + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// UnwrapDEKBundle decrypts a wrapped DEKBundle using the key ID recorded in the envelope.
func (r *KEKRing) UnwrapDEKBundle(projectID, snapshotID, wrapped string) (DEKBundle, error) {
	parts := strings.Split(wrapped, ".")
	if len(parts) != 3 || parts[0] != "v1" || !validKeyID.MatchString(parts[1]) {
		return DEKBundle{}, errors.New("invalid wrapped snapshot DEK format")
	}
	keyID := parts[1]
	kek, ok := r.keys[keyID]
	if !ok || len(kek) != KEKSize {
		return DEKBundle{}, errors.New("unknown snapshot KEK version")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DEKBundle{}, errors.New("corrupt wrapped snapshot DEK")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return DEKBundle{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return DEKBundle{}, err
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return DEKBundle{}, errors.New("truncated wrapped snapshot DEK")
	}
	nonce := sealed[:gcm.NonceSize()]
	ciphertext := sealed[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, dekAAD(projectID, snapshotID, keyID))
	if err != nil {
		return DEKBundle{}, errors.New("wrapped snapshot DEK authentication failed")
	}
	var wire dekWireBundle
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return DEKBundle{}, errors.New("invalid unwrapped DEK payload")
	}
	primary, err := base64.RawStdEncoding.DecodeString(wire.Primary)
	if err != nil || len(primary) != DEKSize {
		return DEKBundle{}, errors.New("invalid unwrapped primary DEK")
	}
	out := DEKBundle{Primary: primary}
	if len(wire.Ancestors) > 0 {
		out.Ancestors = make(map[string][]byte, len(wire.Ancestors))
		for id, enc := range wire.Ancestors {
			k, err := base64.RawStdEncoding.DecodeString(enc)
			if err != nil || len(k) != DEKSize {
				return DEKBundle{}, errors.New("invalid unwrapped ancestor DEK")
			}
			out.Ancestors[id] = k
		}
	}
	if err := out.validate(); err != nil {
		return DEKBundle{}, err
	}
	return out, nil
}

// ChunkAAD returns the canonical AEAD additional authenticated data binding a
// chunk ciphertext to its header, originating snapshot, plaintext digest, and index.
func ChunkAAD(header []byte, snapshotID, plainSHA256 string, chunkIndex uint64) []byte {
	var b bytes.Buffer
	b.Grow(len(header) + len(snapshotID) + len(plainSHA256) + 48)
	b.WriteString("hybridbox-chunk-v1\x00")
	b.Write(header)
	b.WriteByte(0)
	b.WriteString(snapshotID)
	b.WriteByte(0)
	b.WriteString(plainSHA256)
	b.WriteByte(0)
	b.WriteString(strconv.FormatUint(chunkIndex, 10))
	return b.Bytes()
}

// EncryptChunk gzip-compresses plain and encrypts it with AES-256-GCM using a
// fresh 12-byte random nonce and AAD bound to snapshotID, plainSHA256, and chunkIndex.
func EncryptChunk(dek []byte, snapshotID, plainSHA256 string, chunkIndex uint64, plain []byte) ([]byte, string, error) {
	if len(dek) != DEKSize {
		return nil, "", errors.New("invalid chunk DEK length")
	}
	if !isHexDigest(plainSHA256) {
		return nil, "", errors.New("invalid chunk plaintext digest")
	}
	actualPlain := sha256Hex(plain)
	if subtle.ConstantTimeCompare([]byte(actualPlain), []byte(plainSHA256)) != 1 {
		return nil, "", errors.New("chunk plaintext digest mismatch")
	}
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(plain); err != nil {
		_ = zw.Close()
		return nil, "", err
	}
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	header := []byte{chunkMagic[0], chunkMagic[1], chunkMagic[2], chunkMagic[3], chunkFormatVersion, chunkFlagGzip}
	nonce := make([]byte, chunkNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	aad := ChunkAAD(header, snapshotID, plainSHA256, chunkIndex)
	out := make([]byte, 0, chunkHeaderLen+chunkNonceLen+compressed.Len()+gcm.Overhead())
	out = append(out, header...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, compressed.Bytes(), aad)
	return out, sha256Hex(out), nil
}

// DecryptChunk verifies cipherBlob's SHA-256, header, AEAD tag, bounded gzip
// expansion, and plaintext SHA-256, failing closed on any single-bit tamper.
func DecryptChunk(dek []byte, snapshotID, expectedPlainSHA256 string, chunkIndex uint64, expectedCipherSHA256 string, cipherBlob []byte, maxPlainBytes int64) ([]byte, error) {
	if len(dek) != DEKSize {
		return nil, errors.New("invalid chunk DEK length")
	}
	if !isHexDigest(expectedPlainSHA256) || !isHexDigest(expectedCipherSHA256) {
		return nil, errors.New("invalid expected chunk digest")
	}
	if maxPlainBytes <= 0 {
		maxPlainBytes = DefaultMaxChunkSize
	}
	actualCipher := sha256Hex(cipherBlob)
	if subtle.ConstantTimeCompare([]byte(actualCipher), []byte(expectedCipherSHA256)) != 1 {
		return nil, errors.New("chunk ciphertext digest mismatch")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(cipherBlob) < chunkHeaderLen+chunkNonceLen+gcm.Overhead() {
		return nil, errors.New("truncated chunk ciphertext")
	}
	header := cipherBlob[:chunkHeaderLen]
	if string(header[:4]) != chunkMagic || header[4] != chunkFormatVersion || header[5] != chunkFlagGzip {
		return nil, errors.New("unsupported chunk ciphertext header")
	}
	nonce := cipherBlob[chunkHeaderLen : chunkHeaderLen+chunkNonceLen]
	ciphertext := cipherBlob[chunkHeaderLen+chunkNonceLen:]
	aad := ChunkAAD(header, snapshotID, expectedPlainSHA256, chunkIndex)
	compressed, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("chunk AEAD authentication failed")
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, errors.New("corrupt compressed chunk")
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(zr, maxPlainBytes+1))
	if err != nil {
		return nil, errors.New("failed to decompress chunk")
	}
	if int64(len(plain)) > maxPlainBytes {
		return nil, errors.New("decompressed chunk exceeds safety limit")
	}
	actualPlain := sha256Hex(plain)
	if subtle.ConstantTimeCompare([]byte(actualPlain), []byte(expectedPlainSHA256)) != 1 {
		return nil, errors.New("chunk plaintext digest mismatch")
	}
	return plain, nil
}

// ChunkDescriptor records the content-addressed storage location and AEAD
// binding parameters for one encrypted chunk inside a ManifestEnvelope.
type ChunkDescriptor struct {
	PlainSHA256      string `json:"plain_sha256"`
	CipherSHA256     string `json:"cipher_sha256"`
	ChunkKey         string `json:"chunk_key"`
	SizeBytes        int64  `json:"size_bytes"`
	OriginSnapshotID string `json:"origin_snapshot_id"`
	ChunkIndex       uint64 `json:"chunk_index"`
}

// ManifestEnvelope is the exact object stored at ManifestURL. Its SHA-256 is
// committed into Snapshot.ManifestSHA256 and signed by the control plane.
type ManifestEnvelope struct {
	Version  int                       `json:"version"`
	Manifest protocol.SnapshotManifest `json:"manifest"`
	Chunks   []ChunkDescriptor         `json:"chunks"`
}

type snapshotSignPayload struct {
	Domain           string `json:"domain"`
	SnapshotID       string `json:"snapshot_id"`
	OrgID            string `json:"org_id,omitempty"`
	Project          string `json:"project"`
	Owner            string `json:"owner"`
	SourceSandboxID  string `json:"source_sandbox_id"`
	ParentSnapshotID string `json:"parent_snapshot_id,omitempty"`
	Format           string `json:"format"`
	Arch             string `json:"arch"`
	LogicalBytes     int64  `json:"logical_bytes"`
	StoredBytes      int64  `json:"stored_bytes"`
	ChunkCount       int    `json:"chunk_count"`
	ManifestSHA256   string `json:"manifest_sha256"`
	WrappedDEK       string `json:"wrapped_dek"`
}

func canonicalSignBytes(s protocol.Snapshot) ([]byte, error) {
	p := snapshotSignPayload{
		Domain:           "hybridbox-snapshot-v1",
		SnapshotID:       s.SnapshotID,
		OrgID:            s.OrgID,
		Project:          s.Project,
		Owner:            s.Owner,
		SourceSandboxID:  s.SourceSandboxID,
		ParentSnapshotID: s.ParentSnapshotID,
		Format:           s.Format,
		Arch:             s.Arch,
		LogicalBytes:     s.LogicalBytes,
		StoredBytes:      s.StoredBytes,
		ChunkCount:       s.ChunkCount,
		ManifestSHA256:   s.ManifestSHA256,
		WrappedDEK:       s.WrappedDEK,
	}
	return json.Marshal(p)
}

// SignSnapshot produces the control-plane Ed25519 signature over canonical
// snapshot metadata including ManifestSHA256 and WrappedDEK.
func SignSnapshot(priv ed25519.PrivateKey, s protocol.Snapshot) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 signing key")
	}
	if !isHexDigest(s.ManifestSHA256) || s.WrappedDEK == "" {
		return "", errors.New("snapshot metadata incomplete for signing")
	}
	payload, err := canonicalSignBytes(s)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, payload)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifySnapshotSignature verifies the control-plane Ed25519 signature on a snapshot.
func VerifySnapshotSignature(pub ed25519.PublicKey, s protocol.Snapshot) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid control plane Ed25519 public key")
	}
	if s.Signature == "" || !isHexDigest(s.ManifestSHA256) || s.WrappedDEK == "" {
		return errors.New("missing snapshot signature or metadata")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid snapshot signature encoding")
	}
	payload, err := canonicalSignBytes(s)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("snapshot signature verification failed")
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isHexDigest(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
