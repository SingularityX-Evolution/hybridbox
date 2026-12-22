package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	SnapshotFormatFileTreeCDC = "filetree-cdc-v1"
	SnapshotStateCreating     = "creating"
	SnapshotStateReady        = "ready"
	SnapshotStateDeleting     = "deleting"
	SnapshotStateFailed       = "failed"
)

// Paths are relative POSIX names rooted at /workspace. Mode contains only
// permission bits and the optional sticky bit, never a file type.
type SnapshotEntry struct {
	Path         string   `json:"path"`
	Type         string   `json:"type"`
	Mode         uint32   `json:"mode"`
	Size         int64    `json:"size"`
	ModTimeNS    int64    `json:"mod_time_ns"`
	LinkTarget   string   `json:"link_target,omitempty"`
	ChunkDigests []string `json:"chunk_digests,omitempty"`
}

func snapshotDigest(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (e SnapshotEntry) Validate() error {
	if !fs.ValidPath(e.Path) || e.Path == "." || strings.ContainsAny(e.Path, "\\:\x00") {
		return errors.New("invalid relative workspace path")
	}
	if e.Mode&^01777 != 0 || e.Size < 0 {
		return errors.New("invalid snapshot permissions or size")
	}
	if e.Type != "file" && (e.Size != 0 || len(e.ChunkDigests) != 0) {
		return errors.New("only files may carry snapshot content")
	}
	if e.Type != "symlink" && e.LinkTarget != "" {
		return errors.New("unexpected snapshot link target")
	}
	switch e.Type {
	case "file":
		if (e.Size == 0) != (len(e.ChunkDigests) == 0) {
			return errors.New("file size and chunk list mismatch")
		}
		for _, digest := range e.ChunkDigests {
			if !snapshotDigest(digest) {
				return errors.New("invalid snapshot chunk digest")
			}
		}
	case "dir":
	case "symlink":
		// Canonical relative targets can only climb before descending.
		// Importers must also prevent following links while writing files.
		t := e.LinkTarget
		if t == "" || !utf8.ValidString(t) || path.IsAbs(t) || strings.ContainsAny(t, "\\:\x00") ||
			path.Clean(t) != t || !fs.ValidPath(path.Join(path.Dir(e.Path), t)) {
			return errors.New("invalid workspace link target")
		}
	default:
		return errors.New("unsupported snapshot entry type")
	}
	return nil
}

type SnapshotManifest struct {
	Version          int             `json:"version"`
	Format           string          `json:"format"`
	SnapshotID       string          `json:"snapshot_id"`
	OrgID            string          `json:"org_id,omitempty"`
	Project          string          `json:"project"`
	Owner            string          `json:"owner"`
	SourceSandboxID  string          `json:"source_sandbox_id"`
	ParentSnapshotID string          `json:"parent_snapshot_id,omitempty"`
	Arch             string          `json:"arch"`
	RootPath         string          `json:"root_path"`
	LogicalBytes     int64           `json:"logical_bytes"`
	StoredBytes      int64           `json:"stored_bytes"`
	ChunkCount       int             `json:"chunk_count"`
	PlainTreeSHA256  string          `json:"plain_tree_sha256"`
	Entries          []SnapshotEntry `json:"entries"`
	CreatedAt        time.Time       `json:"created_at"`
}

// CanonicalTreeSHA256 hashes the compact JSON entry array in bytewise path
// order. Chunk order is significant. The caller's entries are never reordered.
func (m SnapshotManifest) CanonicalTreeSHA256() (string, error) {
	if m.RootPath != "/workspace" {
		return "", errors.New("invalid snapshot root")
	}
	entries := append([]SnapshotEntry{}, m.Entries...)
	slices.SortFunc(entries, func(a, b SnapshotEntry) int { return strings.Compare(a.Path, b.Path) })
	seen := make(map[string]string, len(entries))
	for _, e := range entries {
		if err := e.Validate(); err != nil {
			return "", err
		}
		if seen[e.Path] != "" {
			return "", errors.New("duplicate snapshot path")
		}
		for parent := path.Dir(e.Path); parent != "."; parent = path.Dir(parent) {
			if typ := seen[parent]; typ != "" && typ != "dir" {
				return "", errors.New("non-directory snapshot ancestor")
			}
		}
		seen[e.Path] = e.Type
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type Snapshot struct {
	SnapshotID       string    `json:"snapshot_id"`
	OrgID            string    `json:"org_id,omitempty"`
	Project          string    `json:"project"`
	Owner            string    `json:"owner"`
	SourceSandboxID  string    `json:"source_sandbox_id"`
	ParentSnapshotID string    `json:"parent_snapshot_id,omitempty"`
	Name             string    `json:"name"`
	Format           string    `json:"format"`
	State            string    `json:"state"`
	Reason           string    `json:"reason,omitempty"`
	Arch             string    `json:"arch"`
	ManifestSHA256   string    `json:"manifest_sha256,omitempty"`
	WrappedDEK       string    `json:"wrapped_dek,omitempty"`
	Signature        string    `json:"signature,omitempty"`
	LogicalBytes     int64     `json:"logical_bytes"`
	StoredBytes      int64     `json:"stored_bytes"`
	ChunkCount       int       `json:"chunk_count"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	DeletedAt        time.Time `json:"deleted_at,omitzero"`
}

func (s Snapshot) Validate() error {
	if !ValidID(s.SnapshotID) || !ValidID(s.SourceSandboxID) || !ValidID(s.Project) ||
		(s.OrgID != "" && !ValidID(s.OrgID)) || strings.TrimSpace(s.Owner) == "" ||
		(s.ParentSnapshotID != "" && (!ValidID(s.ParentSnapshotID) || s.ParentSnapshotID == s.SnapshotID)) {
		return errors.New("invalid snapshot identity")
	}
	if s.Format != SnapshotFormatFileTreeCDC || (s.Arch != "amd64" && s.Arch != "arm64") ||
		s.LogicalBytes < 0 || s.StoredBytes < 0 || s.ChunkCount < 0 || (s.ManifestSHA256 != "" && !snapshotDigest(s.ManifestSHA256)) {
		return errors.New("invalid snapshot metadata")
	}
	switch s.State {
	case SnapshotStateCreating, SnapshotStateDeleting, SnapshotStateFailed:
	case SnapshotStateReady:
		if s.ManifestSHA256 == "" || s.WrappedDEK == "" || s.Signature == "" || !s.DeletedAt.IsZero() {
			return errors.New("incomplete ready snapshot")
		}
	default:
		return errors.New("invalid snapshot state")
	}
	return nil
}

type SnapshotCreateRequest struct {
	Name             string `json:"name,omitempty"`
	ParentSnapshotID string `json:"parent_snapshot_id,omitempty"`
}

type SnapshotChunkRef struct {
	ChunkKey     string `json:"chunk_key"`
	CipherSHA256 string `json:"cipher_sha256"`
	PlainSHA256  string `json:"plain_sha256"`
	SizeBytes    int64  `json:"size_bytes"`
}

func validChunkKey(key string) bool {
	return key != "" && len(key) <= 1024 && utf8.ValidString(key) &&
		strings.IndexFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) == -1
}

func (c SnapshotChunkRef) Validate() error {
	if !validChunkKey(c.ChunkKey) || !snapshotDigest(c.CipherSHA256) || !snapshotDigest(c.PlainSHA256) || c.SizeBytes <= 0 {
		return errors.New("invalid snapshot chunk reference")
	}
	return nil
}

type SnapshotPresignedURL struct {
	ChunkKey  string    `json:"chunk_key,omitempty"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Tickets stay in memory on the node. Refresh by fetching commands again.
type SnapshotTransferTicket struct {
	SnapshotID           string                 `json:"snapshot_id"`
	ExpiresAt            time.Time              `json:"expires_at"`
	WrappedDEK           string                 `json:"wrapped_dek"`
	ManifestSHA256       string                 `json:"manifest_sha256,omitempty"`
	ParentManifestSHA256 string                 `json:"parent_manifest_sha256,omitempty"`
	ManifestURL          *SnapshotPresignedURL  `json:"manifest_url,omitempty"`
	ParentManifestURL    *SnapshotPresignedURL  `json:"parent_manifest_url,omitempty"`
	Chunks               []SnapshotPresignedURL `json:"chunks,omitempty"`
}

// ValidateSnapshotTransfer binds short-lived authority to one command.
// URL signatures and the encrypted envelope are verified by the transfer engine.
func (c Command) ValidateSnapshotTransfer(now time.Time) error {
	b, s, t := c.Sandbox, c.Snapshot, c.SnapshotTicket
	if s == nil || s.Validate() != nil || s.Project != b.Project || s.OrgID != b.OrgID ||
		t == nil || t.SnapshotID != s.SnapshotID || !t.ExpiresAt.After(now) || t.ExpiresAt.After(now.Add(15*time.Minute)) ||
		(t.ParentManifestSHA256 != "" && !snapshotDigest(t.ParentManifestSHA256)) {
		return errors.New("invalid snapshot transfer")
	}
	method := "PUT"
	switch c.Operation.Action {
	case "create":
		method = "GET"
		if s.State != SnapshotStateReady || s.SnapshotID != b.FromSnapshotID || t.ManifestSHA256 != s.ManifestSHA256 || t.WrappedDEK != s.WrappedDEK {
			return errors.New("invalid restore ticket")
		}
	case "snapshot-create":
		if s.State != SnapshotStateCreating || s.SourceSandboxID != b.ID ||
			t.WrappedDEK == "" || (s.WrappedDEK != "" && t.WrappedDEK != s.WrappedDEK) || t.ManifestSHA256 != "" ||
			(s.ParentSnapshotID == "" && (t.ParentManifestSHA256 != "" || t.ParentManifestURL != nil)) {
			return errors.New("invalid snapshot source")
		}
	default:
		return errors.New("unexpected snapshot transfer")
	}
	valid := func(v SnapshotPresignedURL, verb string) bool {
		u, err := url.Parse(v.URL)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
			v.Method != verb || !v.ExpiresAt.After(now) || v.ExpiresAt.After(t.ExpiresAt) {
			return false
		}
		if u.Scheme == "http" {
			ip, err := netip.ParseAddr(u.Hostname())
			return u.Hostname() == "localhost" || (err == nil && ip.IsLoopback())
		}
		return u.Scheme == "https"
	}
	if t.ManifestURL == nil || !valid(*t.ManifestURL, method) ||
		(t.ParentManifestURL != nil && (s.ParentSnapshotID == "" || t.ParentManifestSHA256 == "" || !valid(*t.ParentManifestURL, "GET"))) {
		return errors.New("invalid snapshot manifest URL")
	}
	for _, chunk := range t.Chunks {
		if !validChunkKey(chunk.ChunkKey) || !valid(chunk, method) {
			return errors.New("invalid snapshot chunk URL")
		}
	}
	return nil
}

type SnapshotOperationResult struct {
	SnapshotID      string             `json:"snapshot_id"`
	ManifestSHA256  string             `json:"manifest_sha256,omitempty"`
	PlainTreeSHA256 string             `json:"plain_tree_sha256,omitempty"`
	LogicalBytes    int64              `json:"logical_bytes"`
	StoredBytes     int64              `json:"stored_bytes"`
	ChunkCount      int                `json:"chunk_count"`
	Chunks          []SnapshotChunkRef `json:"chunks,omitempty"`
}

// Validate checks the full export result. A restore only acknowledges its ID.
func (r SnapshotOperationResult) Validate() error {
	if !ValidID(r.SnapshotID) || !snapshotDigest(r.ManifestSHA256) || !snapshotDigest(r.PlainTreeSHA256) ||
		r.LogicalBytes < 0 || r.StoredBytes < 0 || r.ChunkCount != len(r.Chunks) {
		return errors.New("invalid snapshot result")
	}
	for _, c := range r.Chunks {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

type SnapshotQuotaSpec struct {
	MaxSnapshots   int `json:"max_snapshots"`
	MaxSnapshotMiB int `json:"max_snapshot_mib"`
}

func (q SnapshotQuotaSpec) Validate() error {
	if q.MaxSnapshots < 0 || q.MaxSnapshotMiB < 0 {
		return errors.New("snapshot limits cannot be negative")
	}
	return nil
}
