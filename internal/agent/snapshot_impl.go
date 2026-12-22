package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

const (
	controlPlaceholderHost  = "control.internal"
	snapshotObjectPathPref  = "/v1/snapshot-objects/"
	snapshotSessionChunkKey = "__control_session__"
	snapshotKeyChunkKey     = "__control_key__"
)

func init() {
	snapshotExecute = executeSnapshot
	snapshotRestore = restoreSnapshot
}

type transferTransport struct {
	controlOrigin  string
	controlClient  *http.Client
	externalClient *http.Client
}

func newTransferTransport(cfg client.Config) (*transferTransport, error) {
	controlOrigin := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	ext := &http.Client{
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			Proxy:           nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctrl := ext
	if cfg.CAFile != "" {
		rawCA, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read pinned control CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rawCA) {
			return nil, errors.New("invalid pinned control CA")
		}
		tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if cfg.CertFile != "" && cfg.KeyFile != "" {
			certPEM, err := os.ReadFile(cfg.CertFile)
			if err != nil {
				return nil, fmt.Errorf("read device certificate: %w", err)
			}
			keyPEM, err := client.ReadPrivateFile(cfg.KeyFile, 1<<20)
			if err != nil {
				return nil, fmt.Errorf("read device private key: %w", err)
			}
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, fmt.Errorf("load device key pair: %w", err)
			}
			tc.Certificates = []tls.Certificate{cert}
		}
		ctrl = &http.Client{
			Timeout: 5 * time.Minute,
			Transport: &http.Transport{
				TLSClientConfig: tc,
				Proxy:           nil,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &transferTransport{
		controlOrigin:  controlOrigin,
		controlClient:  ctrl,
		externalClient: ext,
	}, nil
}

func (t *transferTransport) close() {
	if t.controlClient != nil {
		t.controlClient.CloseIdleConnections()
	}
	if t.externalClient != nil && t.externalClient != t.controlClient {
		t.externalClient.CloseIdleConnections()
	}
}

func (t *transferTransport) resolve(rawURL string) (string, *http.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", nil, errors.New("invalid snapshot transfer URL")
	}
	if u.Host == controlPlaceholderHost && strings.HasPrefix(u.Path, snapshotObjectPathPref) {
		if t.controlOrigin == "" {
			return "", nil, errors.New("control plane URL unavailable for snapshot transfer")
		}
		base, err := url.Parse(t.controlOrigin)
		if err != nil || base.Host == "" {
			return "", nil, errors.New("invalid control plane URL")
		}
		u.Scheme = base.Scheme
		u.Host = base.Host
		return u.String(), t.controlClient, nil
	}
	if t.controlOrigin != "" && (u.Scheme+"://"+u.Host) == t.controlOrigin {
		return rawURL, t.controlClient, nil
	}
	return rawURL, t.externalClient, nil
}

func (t *transferTransport) putBytes(ctx context.Context, rawURL string, payload []byte, contentType string) ([]byte, error) {
	target, hc, err := t.resolve(rawURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.ContentLength = int64(len(payload))
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 4<<20 {
		return nil, errors.New("transfer response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("snapshot upload rejected with status %d", resp.StatusCode)
	}
	return body, nil
}

func (t *transferTransport) getBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	target, hc, err := t.resolve(rawURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("snapshot download rejected with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("downloaded snapshot object exceeds size limit")
	}
	return data, nil
}

func executeSnapshot(ctx context.Context, a *agent, rt protocol.Runtime, c protocol.Command) (protocol.SnapshotOperationResult, error) {
	ws, ok := rt.(protocol.SnapshotWorkspaceRuntime)
	if !ok {
		return protocol.SnapshotOperationResult{}, errors.New("runtime does not support workspace snapshot export")
	}
	if c.Snapshot == nil || c.SnapshotTicket == nil || c.SnapshotTicket.ManifestURL == nil {
		return protocol.SnapshotOperationResult{}, errors.New("snapshot transfer ticket incomplete")
	}
	var sessionURL string
	for _, ch := range c.SnapshotTicket.Chunks {
		if ch.ChunkKey == snapshotSessionChunkKey && ch.Method == http.MethodPut {
			sessionURL = ch.URL
			break
		}
	}
	if sessionURL == "" {
		return protocol.SnapshotOperationResult{}, errors.New("snapshot export session URL missing")
	}

	tx, err := newTransferTransport(a.cfg.Client)
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	defer tx.close()

	openReq, _ := json.Marshal(map[string]string{"action": "open"})
	openRaw, err := tx.putBytes(ctx, sessionURL, openReq, "application/json")
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}
	var sessionInfo struct {
		DEKBundle        snapshot.DEKBundle `json:"dek_bundle"`
		ProjectScopeHMAC string             `json:"project_scope_hmac"`
		ChunkPrefix      string             `json:"chunk_prefix"`
	}
	if err := json.Unmarshal(openRaw, &sessionInfo); err != nil {
		return protocol.SnapshotOperationResult{}, errors.New("invalid snapshot session response")
	}

	var parentEnv *snapshot.ManifestEnvelope
	if c.SnapshotTicket.ParentManifestURL != nil {
		rawParent, err := tx.getBytes(ctx, c.SnapshotTicket.ParentManifestURL.URL, snapshot.MaxManifestBytes)
		if err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
		env, err := snapshot.ParseVerifiedManifest(rawParent, c.SnapshotTicket.ParentManifestSHA256)
		if err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
		if env.Manifest.Project != c.Snapshot.Project || env.Manifest.SnapshotID != c.Snapshot.ParentSnapshotID {
			return protocol.SnapshotOperationResult{}, errors.New("parent snapshot manifest scope mismatch")
		}
		parentEnv = &env
	}

	presignAndUpload := func(ctx context.Context, chunkKey string, cipherBlob []byte) error {
		reqBody, err := json.Marshal(map[string]any{
			"action": "presign",
			"chunks": []map[string]any{
				{"chunk_key": chunkKey, "size_bytes": int64(len(cipherBlob))},
			},
		})
		if err != nil {
			return err
		}
		raw, err := tx.putBytes(ctx, sessionURL, reqBody, "application/json")
		if err != nil {
			return err
		}
		var resp struct {
			Chunks []protocol.SnapshotPresignedURL `json:"chunks"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Chunks) != 1 || resp.Chunks[0].ChunkKey != chunkKey || resp.Chunks[0].Method != http.MethodPut {
			return errors.New("invalid chunk presign response")
		}
		_, err = tx.putBytes(ctx, resp.Chunks[0].URL, cipherBlob, "application/octet-stream")
		return err
	}

	uploadManifest := func(ctx context.Context, rawManifest []byte) error {
		_, err := tx.putBytes(ctx, c.SnapshotTicket.ManifestURL.URL, rawManifest, "application/json")
		return err
	}

	return snapshot.Export(ctx, snapshot.ExportParams{
		Snapshot:         *c.Snapshot,
		DEK:              sessionInfo.DEKBundle.Primary,
		ProjectScopeHMAC: sessionInfo.ProjectScopeHMAC,
		ChunkPrefix:      sessionInfo.ChunkPrefix,
		ParentManifest:   parentEnv,
		UploadChunk:      presignAndUpload,
		UploadManifest:   uploadManifest,
	}, func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
		return ws.ExportWorkspaceTree(ctx, c.Sandbox, emit)
	})
}

func restoreSnapshot(ctx context.Context, a *agent, rt protocol.Runtime, c protocol.Command) error {
	ws, ok := rt.(protocol.SnapshotWorkspaceRuntime)
	if !ok {
		return errors.New("runtime does not support workspace snapshot restore")
	}
	if c.Snapshot == nil || c.SnapshotTicket == nil || c.SnapshotTicket.ManifestURL == nil {
		return errors.New("snapshot restore ticket incomplete")
	}
	if err := snapshot.VerifySnapshotSignature(a.public, *c.Snapshot); err != nil {
		return err
	}
	var keyURL string
	chunkURLs := make(map[string]string, len(c.SnapshotTicket.Chunks))
	for _, ch := range c.SnapshotTicket.Chunks {
		if ch.Method != http.MethodGet {
			return errors.New("unexpected non-GET URL in restore ticket")
		}
		if ch.ChunkKey == snapshotKeyChunkKey {
			keyURL = ch.URL
			continue
		}
		chunkURLs[ch.ChunkKey] = ch.URL
	}
	if keyURL == "" {
		return errors.New("snapshot restore key URL missing")
	}

	tx, err := newTransferTransport(a.cfg.Client)
	if err != nil {
		return err
	}
	defer tx.close()

	keyRaw, err := tx.getBytes(ctx, keyURL, 1<<20)
	if err != nil {
		return err
	}
	var keyResp struct {
		DEKBundle snapshot.DEKBundle `json:"dek_bundle"`
	}
	if err := json.Unmarshal(keyRaw, &keyResp); err != nil {
		return errors.New("invalid restore key response")
	}

	return snapshot.Restore(ctx, snapshot.RestoreParams{
		Snapshot:         *c.Snapshot,
		ControlPublicKey: a.public,
		DEKs:             keyResp.DEKBundle,
		DownloadManifest: func(ctx context.Context) ([]byte, error) {
			return tx.getBytes(ctx, c.SnapshotTicket.ManifestURL.URL, snapshot.MaxManifestBytes)
		},
		DownloadChunk: func(ctx context.Context, chunkKey string) ([]byte, error) {
			u, ok := chunkURLs[chunkKey]
			if !ok {
				return nil, errors.New("missing presigned download URL for chunk")
			}
			return tx.getBytes(ctx, u, snapshot.MaxChunkCipherBytes)
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		return ws.ImportWorkspaceTree(ctx, c.Sandbox, entries, open)
	})
}
