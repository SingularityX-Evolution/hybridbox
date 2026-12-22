package snapshot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ExportParams configures one workspace export into encrypted CAS chunks and a manifest.
type ExportParams struct {
	Snapshot         protocol.Snapshot
	DEK              []byte
	ProjectScopeHMAC string
	ChunkPrefix      string
	ParentManifest   *ManifestEnvelope
	Chunker          ChunkerConfig
	Limits           TreeLimits
	Now              time.Time
	UploadChunk      func(ctx context.Context, chunkKey string, cipherBlob []byte) error
	UploadManifest   func(ctx context.Context, rawManifest []byte) error
}

// Export streams the workspace from runtimeExport, chunks files with FastCDC,
// reuses unchanged encrypted chunks from ParentManifest (same-project incremental
// dedup), encrypts new chunks with AEAD, uploads them, and uploads the manifest.
func Export(ctx context.Context, params ExportParams, runtimeExport func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error) (protocol.SnapshotOperationResult, error) {
	if len(params.DEK) != DEKSize || !isHexDigest(params.ProjectScopeHMAC) {
		return protocol.SnapshotOperationResult{}, errors.New("invalid snapshot export encryption context")
	}
	if params.UploadChunk == nil || params.UploadManifest == nil {
		return protocol.SnapshotOperationResult{}, errors.New("snapshot upload callbacks required")
	}
	limits := params.Limits.normalize()
	chunkCfg, err := params.Chunker.normalize()
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	expectedPrefix, err := JoinObjectKey(params.ChunkPrefix, "chunks", params.ProjectScopeHMAC)
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	expectedPrefix += "/"

	parentByPlain := make(map[string]ChunkDescriptor)
	if params.ParentManifest != nil {
		for _, desc := range params.ParentManifest.Chunks {
			if isHexDigest(desc.PlainSHA256) && isHexDigest(desc.CipherSHA256) &&
				strings.HasPrefix(desc.ChunkKey, expectedPrefix) && desc.SizeBytes > 0 {
				parentByPlain[desc.PlainSHA256] = desc
			}
		}
	}

	usedByPlain := make(map[string]ChunkDescriptor)
	orderedChunks := make([]ChunkDescriptor, 0)
	entries := make([]protocol.SnapshotEntry, 0)
	seenPaths := make(map[string]string)

	var logicalBytes int64
	var storedBytes int64
	var nextChunkIndex uint64

	emit := func(entry protocol.SnapshotEntry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(entries) >= limits.MaxEntries {
			return errors.New("snapshot entry count exceeds limit")
		}
		if err := validateEntryHeader(entry); err != nil {
			return err
		}
		if seenPaths[entry.Path] != "" {
			return errors.New("duplicate workspace entry path")
		}
		seenPaths[entry.Path] = entry.Type

		if entry.Type == "file" {
			if entry.Size > limits.MaxFileBytes || entry.Size > limits.MaxLogicalBytes-logicalBytes {
				return errors.New("snapshot logical size exceeds limit")
			}
			var digests []string
			if entry.Size > 0 {
				if r == nil {
					return errors.New("missing file reader during export")
				}
				readBytes, err := ChunkReader(io.LimitReader(r, entry.Size+1), chunkCfg, func(chunk []byte) error {
					plainDigest := sha256Hex(chunk)
					if _, exists := usedByPlain[plainDigest]; exists {
						digests = append(digests, plainDigest)
						return nil
					}
					if reused, ok := parentByPlain[plainDigest]; ok {
						usedByPlain[plainDigest] = reused
						orderedChunks = append(orderedChunks, reused)
						storedBytes += reused.SizeBytes
						digests = append(digests, plainDigest)
						return nil
					}
					idx := nextChunkIndex
					nextChunkIndex++
					cipherBlob, cipherDigest, err := EncryptChunk(params.DEK, params.Snapshot.SnapshotID, plainDigest, idx, chunk)
					if err != nil {
						return err
					}
					if int64(len(cipherBlob)) > MaxChunkCipherBytes {
						return errors.New("encrypted chunk exceeds transfer limit")
					}
					chunkKey, err := JoinObjectKey(params.ChunkPrefix, "chunks", params.ProjectScopeHMAC, cipherDigest)
					if err != nil {
						return err
					}
					if err := params.UploadChunk(ctx, chunkKey, cipherBlob); err != nil {
						return err
					}
					desc := ChunkDescriptor{
						PlainSHA256:      plainDigest,
						CipherSHA256:     cipherDigest,
						ChunkKey:         chunkKey,
						SizeBytes:        int64(len(cipherBlob)),
						OriginSnapshotID: params.Snapshot.SnapshotID,
						ChunkIndex:       idx,
					}
					usedByPlain[plainDigest] = desc
					orderedChunks = append(orderedChunks, desc)
					storedBytes += desc.SizeBytes
					digests = append(digests, plainDigest)
					return nil
				})
				if err != nil {
					return err
				}
				if readBytes != entry.Size {
					return fmt.Errorf("file %q byte count mismatch: read %d want %d", entry.Path, readBytes, entry.Size)
				}
			}
			entry.ChunkDigests = digests
			logicalBytes += entry.Size
		}
		if err := entry.Validate(); err != nil {
			return err
		}
		entries = append(entries, entry)
		return nil
	}

	if err := runtimeExport(ctx, emit); err != nil {
		return protocol.SnapshotOperationResult{}, err
	}

	slices.SortFunc(entries, func(a, b protocol.SnapshotEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	manifest := protocol.SnapshotManifest{
		Version:          1,
		Format:           protocol.SnapshotFormatFileTreeCDC,
		SnapshotID:       params.Snapshot.SnapshotID,
		OrgID:            params.Snapshot.OrgID,
		Project:          params.Snapshot.Project,
		Owner:            params.Snapshot.Owner,
		SourceSandboxID:  params.Snapshot.SourceSandboxID,
		ParentSnapshotID: params.Snapshot.ParentSnapshotID,
		Arch:             params.Snapshot.Arch,
		RootPath:         "/workspace",
		LogicalBytes:     logicalBytes,
		StoredBytes:      storedBytes,
		ChunkCount:       len(orderedChunks),
		Entries:          entries,
		CreatedAt:        now,
	}
	treeSHA, err := manifest.CanonicalTreeSHA256()
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	manifest.PlainTreeSHA256 = treeSHA

	envelope := ManifestEnvelope{
		Version:  1,
		Manifest: manifest,
		Chunks:   orderedChunks,
	}
	rawManifest, err := json.Marshal(envelope)
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	if int64(len(rawManifest)) > MaxManifestBytes {
		return protocol.SnapshotOperationResult{}, errors.New("snapshot manifest exceeds size limit")
	}
	manifestSHA := sha256Hex(rawManifest)
	if err := params.UploadManifest(ctx, rawManifest); err != nil {
		return protocol.SnapshotOperationResult{}, err
	}

	refs := make([]protocol.SnapshotChunkRef, 0, len(orderedChunks))
	for _, c := range orderedChunks {
		refs = append(refs, protocol.SnapshotChunkRef{
			ChunkKey:     c.ChunkKey,
			CipherSHA256: c.CipherSHA256,
			PlainSHA256:  c.PlainSHA256,
			SizeBytes:    c.SizeBytes,
		})
	}
	res := protocol.SnapshotOperationResult{
		SnapshotID:      params.Snapshot.SnapshotID,
		ManifestSHA256:  manifestSHA,
		PlainTreeSHA256: treeSHA,
		LogicalBytes:    logicalBytes,
		StoredBytes:     storedBytes,
		ChunkCount:      len(refs),
		Chunks:          refs,
	}
	if err := res.Validate(); err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	return res, nil
}

// ParseVerifiedManifest validates rawManifest against expectedSHA256 and
// verifies CanonicalTreeSHA256 and chunk descriptor consistency.
func ParseVerifiedManifest(rawManifest []byte, expectedSHA256 string) (ManifestEnvelope, error) {
	if int64(len(rawManifest)) > MaxManifestBytes {
		return ManifestEnvelope{}, errors.New("manifest exceeds size limit")
	}
	if !isHexDigest(expectedSHA256) {
		return ManifestEnvelope{}, errors.New("invalid expected manifest digest")
	}
	actual := sha256Hex(rawManifest)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA256)) != 1 {
		return ManifestEnvelope{}, errors.New("manifest digest mismatch")
	}
	var env ManifestEnvelope
	dec := json.NewDecoder(bytes.NewReader(rawManifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return ManifestEnvelope{}, errors.New("corrupt snapshot manifest JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ManifestEnvelope{}, errors.New("trailing snapshot manifest data")
	}
	if env.Version != 1 || env.Manifest.Version != 1 || env.Manifest.Format != protocol.SnapshotFormatFileTreeCDC {
		return ManifestEnvelope{}, errors.New("unsupported snapshot manifest version or format")
	}
	if env.Manifest.RootPath != "/workspace" {
		return ManifestEnvelope{}, errors.New("invalid snapshot manifest root")
	}
	treeSHA, err := env.Manifest.CanonicalTreeSHA256()
	if err != nil {
		return ManifestEnvelope{}, err
	}
	if subtle.ConstantTimeCompare([]byte(treeSHA), []byte(env.Manifest.PlainTreeSHA256)) != 1 {
		return ManifestEnvelope{}, errors.New("canonical workspace tree digest mismatch")
	}
	if env.Manifest.ChunkCount != len(env.Chunks) {
		return ManifestEnvelope{}, errors.New("manifest chunk count mismatch")
	}
	byPlain := make(map[string]ChunkDescriptor, len(env.Chunks))
	var sumStored int64
	for _, c := range env.Chunks {
		if !isHexDigest(c.PlainSHA256) || !isHexDigest(c.CipherSHA256) || ValidateObjectKey(c.ChunkKey) != nil ||
			c.SizeBytes <= 0 || !protocol.ValidID(c.OriginSnapshotID) {
			return ManifestEnvelope{}, errors.New("invalid manifest chunk descriptor")
		}
		if _, dup := byPlain[c.PlainSHA256]; dup {
			return ManifestEnvelope{}, errors.New("duplicate chunk descriptor in manifest")
		}
		byPlain[c.PlainSHA256] = c
		sumStored += c.SizeBytes
	}
	if sumStored != env.Manifest.StoredBytes {
		return ManifestEnvelope{}, errors.New("manifest stored byte total mismatch")
	}
	var sumLogical int64
	for _, e := range env.Manifest.Entries {
		if e.Type == "file" {
			sumLogical += e.Size
			for _, d := range e.ChunkDigests {
				if _, ok := byPlain[d]; !ok {
					return ManifestEnvelope{}, errors.New("manifest file references unknown chunk")
				}
			}
		}
	}
	if sumLogical != env.Manifest.LogicalBytes {
		return ManifestEnvelope{}, errors.New("manifest logical byte total mismatch")
	}
	return env, nil
}

// ValidateManifestIdentity verifies every identity field that restore requires
// to match the signed snapshot record. Shared by control-plane manifest
// registration and restore-side verification so both enforce the exact same contract.
func ValidateManifestIdentity(m protocol.SnapshotManifest, snap protocol.Snapshot) error {
	if m.SnapshotID != snap.SnapshotID || m.OrgID != snap.OrgID ||
		m.Project != snap.Project || m.Owner != snap.Owner ||
		m.SourceSandboxID != snap.SourceSandboxID ||
		m.ParentSnapshotID != snap.ParentSnapshotID ||
		m.Arch != snap.Arch {
		return errors.New("manifest metadata does not match signed snapshot record")
	}
	return nil
}

// RestoreParams configures verified snapshot restoration into a target workspace.
type RestoreParams struct {
	Snapshot         protocol.Snapshot
	ControlPublicKey ed25519.PublicKey
	DEKs             DEKBundle
	Chunker          ChunkerConfig
	Limits           TreeLimits
	MaxPlainChunk    int64
	DownloadManifest func(ctx context.Context) ([]byte, error)
	DownloadChunk    func(ctx context.Context, chunkKey string) ([]byte, error)
	// VerifyExport, when non-nil, re-scans the written workspace after import
	// and verifies the exact CanonicalTreeSHA256 matches the signed manifest.
	VerifyExport func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error
}

// Restore verifies the control-plane Ed25519 signature, verifies the manifest
// SHA-256 and CanonicalTreeSHA256, decrypts and authenticates every chunk
// (failing closed on any bit tamper), and streams entries into runtimeImport.
func Restore(ctx context.Context, params RestoreParams, runtimeImport func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error) error {
	if params.DownloadManifest == nil || params.DownloadChunk == nil {
		return errors.New("snapshot download callbacks required")
	}
	if err := params.Snapshot.Validate(); err != nil {
		return err
	}
	if params.Snapshot.State != protocol.SnapshotStateReady {
		return errors.New("snapshot is not ready for restore")
	}
	if err := VerifySnapshotSignature(params.ControlPublicKey, params.Snapshot); err != nil {
		return err
	}
	rawManifest, err := params.DownloadManifest(ctx)
	if err != nil {
		return err
	}
	env, err := ParseVerifiedManifest(rawManifest, params.Snapshot.ManifestSHA256)
	if err != nil {
		return err
	}
	m := env.Manifest
	if err := ValidateManifestIdentity(m, params.Snapshot); err != nil ||
		m.LogicalBytes != params.Snapshot.LogicalBytes || m.StoredBytes != params.Snapshot.StoredBytes ||
		m.ChunkCount != params.Snapshot.ChunkCount {
		return errors.New("manifest metadata does not match signed snapshot record")
	}
	limits := params.Limits.normalize()
	if len(m.Entries) > limits.MaxEntries || m.LogicalBytes > limits.MaxLogicalBytes {
		return errors.New("snapshot exceeds workspace restore limits")
	}
	maxPlainChunk := params.MaxPlainChunk
	if maxPlainChunk <= 0 {
		maxPlainChunk = DefaultMaxChunkSize
	}

	byPlain := make(map[string]ChunkDescriptor, len(env.Chunks))
	for _, c := range env.Chunks {
		if _, err := params.DEKs.KeyFor(params.Snapshot.SnapshotID, c.OriginSnapshotID); err != nil {
			return err
		}
		byPlain[c.PlainSHA256] = c
	}

	open := func(entry protocol.SnapshotEntry) (io.ReadCloser, error) {
		if entry.Type != "file" {
			return nil, errors.New("cannot open non-regular snapshot entry")
		}
		return &verifiedFileReader{
			ctx:           ctx,
			snapshotID:    params.Snapshot.SnapshotID,
			entry:         entry,
			byPlain:       byPlain,
			deks:          params.DEKs,
			maxPlainChunk: maxPlainChunk,
			downloadChunk: params.DownloadChunk,
		}, nil
	}

	if err := runtimeImport(ctx, m.Entries, open); err != nil {
		return err
	}
	if params.VerifyExport != nil {
		if err := VerifyWorkspaceMatchesManifest(ctx, m, params.Chunker, limits, params.VerifyExport); err != nil {
			return err
		}
	}
	return nil
}

// VerifyWorkspaceMatchesManifest re-scans the restored workspace via exportFn
// using identical FastCDC chunking and canonical sorting, failing closed if any
// file, directory, symlink, mode, mtime, or byte differs from expected.
func VerifyWorkspaceMatchesManifest(ctx context.Context, expected protocol.SnapshotManifest, chunkCfg ChunkerConfig, limits TreeLimits, exportFn func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error) error {
	chunkCfg, err := chunkCfg.normalize()
	if err != nil {
		return err
	}
	limits = limits.normalize()
	entries := make([]protocol.SnapshotEntry, 0, len(expected.Entries))
	seen := make(map[string]string, len(expected.Entries))
	var logicalBytes int64

	err = exportFn(ctx, func(entry protocol.SnapshotEntry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(entries) >= limits.MaxEntries {
			return errors.New("restored workspace entry count exceeds limit")
		}
		if err := validateEntryHeader(entry); err != nil {
			return err
		}
		if seen[entry.Path] != "" {
			return errors.New("duplicate path in restored workspace")
		}
		seen[entry.Path] = entry.Type
		if entry.Type == "symlink" {
			entry.Mode = 0777
		}
		if entry.Type == "file" {
			if entry.Size > limits.MaxFileBytes || entry.Size > limits.MaxLogicalBytes-logicalBytes {
				return errors.New("restored workspace size exceeds limit")
			}
			var digests []string
			if entry.Size > 0 {
				if r == nil {
					return errors.New("missing file reader during restore verification")
				}
				n, cerr := ChunkReader(io.LimitReader(r, entry.Size+1), chunkCfg, func(chunk []byte) error {
					digests = append(digests, sha256Hex(chunk))
					return nil
				})
				if cerr != nil {
					return cerr
				}
				if n != entry.Size {
					return fmt.Errorf("restored file %q size mismatch: got %d want %d", entry.Path, n, entry.Size)
				}
			}
			entry.ChunkDigests = digests
			logicalBytes += entry.Size
		}
		if err := entry.Validate(); err != nil {
			return err
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return fmt.Errorf("post-restore workspace scan failed: %w", err)
	}
	if len(entries) != len(expected.Entries) || logicalBytes != expected.LogicalBytes {
		return errors.New("restored workspace entry count or logical size mismatch")
	}
	actualManifest := protocol.SnapshotManifest{
		RootPath: "/workspace",
		Entries:  entries,
	}
	actualTreeSHA, err := actualManifest.CanonicalTreeSHA256()
	if err != nil {
		return fmt.Errorf("restored workspace canonical tree invalid: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(actualTreeSHA), []byte(expected.PlainTreeSHA256)) != 1 {
		return errors.New("restored workspace canonical tree digest does not match signed manifest")
	}
	return nil
}

type verifiedFileReader struct {
	ctx           context.Context
	snapshotID    string
	entry         protocol.SnapshotEntry
	byPlain       map[string]ChunkDescriptor
	deks          DEKBundle
	maxPlainChunk int64
	downloadChunk func(ctx context.Context, chunkKey string) ([]byte, error)

	chunkIdx int
	cur      []byte
	offset   int
	read     int64
	closed   bool
}

func (r *verifiedFileReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, errors.New("file reader closed")
	}
	for r.offset >= len(r.cur) {
		if r.chunkIdx >= len(r.entry.ChunkDigests) {
			if r.read != r.entry.Size {
				return 0, errors.New("restored file size mismatch")
			}
			return 0, io.EOF
		}
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		digest := r.entry.ChunkDigests[r.chunkIdx]
		r.chunkIdx++
		desc, ok := r.byPlain[digest]
		if !ok {
			return 0, errors.New("missing chunk descriptor")
		}
		dek, err := r.deks.KeyFor(r.snapshotID, desc.OriginSnapshotID)
		if err != nil {
			return 0, err
		}
		cipherBlob, err := r.downloadChunk(r.ctx, desc.ChunkKey)
		if err != nil {
			return 0, err
		}
		plain, err := DecryptChunk(dek, desc.OriginSnapshotID, desc.PlainSHA256, desc.ChunkIndex, desc.CipherSHA256, cipherBlob, r.maxPlainChunk)
		if err != nil {
			return 0, err
		}
		r.cur = plain
		r.offset = 0
	}
	n := copy(p, r.cur[r.offset:])
	r.offset += n
	r.read += int64(n)
	if r.read > r.entry.Size {
		return 0, errors.New("restored file exceeds declared size")
	}
	return n, nil
}

func (r *verifiedFileReader) Close() error {
	r.closed = true
	r.cur = nil
	return nil
}
