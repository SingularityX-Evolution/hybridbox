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
	"slices"
	"strconv"
	"strings"
	"sync"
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
	chunkRegisterPageSize   = 256
	restoreChunkURLPageSize = 256
)

var (
	// reportPayloadBudgetBytes bounds each heartbeat POST /v1/nodes/self/reports
	// payload well below the 1 MiB server MaxBytesReader limit, counting status,
	// capabilities, observations, and operation results together (P2-2).
	reportPayloadBudgetBytes = 768 << 10

	pendingOverflowMu sync.Mutex
	pendingOverflow   = map[*agent]map[string]protocol.OperationResult{}
)

// sanitizeAndBudgetPending migrates any legacy oversized inline snapshot results
// persisted in the local journal before sync runs, then partitions pending results
// by real encoded Report byte budget so sync never hits 1 MiB 4xx errors (P2-2).
func (a *agent) sanitizeAndBudgetPending(ctx context.Context) error {
	a.mu.Lock()
	journalChanged := false
	for opID, saved := range a.journal.Operations {
		if saved.Result == nil {
			continue
		}
		if migrated, changed := migrateOversizedSnapshotResult(*saved.Result); changed {
			cp := migrated
			saved.Result = &cp
			a.journal.Operations[opID] = saved
			if _, ok := a.pending[opID]; ok {
				a.pending[opID] = migrated
			}
			journalChanged = true
		}
	}
	for opID, res := range a.pending {
		if migrated, changed := migrateOversizedSnapshotResult(res); changed {
			a.pending[opID] = migrated
		}
	}
	var saveErr error
	if journalChanged && a.journalDir != "" {
		saveErr = a.journal.save(a.journalDir)
	}
	a.mu.Unlock()
	if saveErr != nil {
		return saveErr
	}
	a.rebalancePendingBudget(ctx, nil)
	return nil
}

func migrateOversizedSnapshotResult(r protocol.OperationResult) (protocol.OperationResult, bool) {
	if r.Snapshot == nil {
		return r, false
	}
	raw, err := json.Marshal(r)
	if err == nil && len(raw) <= maxSnapshotOperationResultBytes {
		return r, false
	}
	return protocol.OperationResult{
		OperationID: r.OperationID,
		State:       "failed",
		Error:       "SnapshotResultMigrationRequired",
		Runtime:     r.Runtime,
	}, true
}

func (a *agent) rebalancePendingBudget(ctx context.Context, status *protocol.NodeStatus) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rebalancePendingBudgetLocked(status)
}

func (a *agent) refillPendingFromOverflow(_ context.Context, status *protocol.NodeStatus) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pending) > 0 {
		return
	}
	pendingOverflowMu.Lock()
	hasOverflow := len(pendingOverflow[a]) > 0
	pendingOverflowMu.Unlock()
	if !hasOverflow {
		return
	}
	a.rebalancePendingBudgetLocked(status)
}

func (a *agent) pendingTotalCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	pendingOverflowMu.Lock()
	defer pendingOverflowMu.Unlock()
	return len(a.pending) + len(pendingOverflow[a])
}

func (a *agent) rebalancePendingBudgetLocked(status *protocol.NodeStatus) {
	pendingOverflowMu.Lock()
	defer pendingOverflowMu.Unlock()

	combined := make(map[string]protocol.OperationResult, len(a.pending)+len(pendingOverflow[a]))
	for k, v := range pendingOverflow[a] {
		combined[k] = v
	}
	for k, v := range a.pending {
		combined[k] = v
	}
	if len(combined) == 0 {
		delete(pendingOverflow, a)
		return
	}

	ids := make([]string, 0, len(combined))
	for id := range combined {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	base := protocol.Report{
		Capabilities: a.capabilities,
		InstanceID:   a.instanceID,
		LeaseEpoch:   a.lease.Epoch,
		Status:       status,
	}
	for _, obs := range a.observations {
		if len(base.Observations) < 1000 {
			base.Observations = append(base.Observations, obs)
		}
	}
	baseRaw, err := json.Marshal(base)
	baseBytes := len(baseRaw)
	if err != nil {
		baseBytes = 0
	}
	// Reserve headroom for transport peer key / address / JSON envelope overhead.
	const envelopeHeadroom = 4096
	budget := reportPayloadBudgetBytes
	if budget <= envelopeHeadroom {
		budget = 768 << 10
	}

	nextPending := make(map[string]protocol.OperationResult)
	nextOverflow := make(map[string]protocol.OperationResult)
	usedBytes := baseBytes + envelopeHeadroom

	for _, id := range ids {
		res := combined[id]
		res, _ = migrateOversizedSnapshotResult(res)
		itemRaw, merr := json.Marshal(res)
		itemBytes := len(itemRaw) + 2
		if merr != nil {
			itemBytes = maxSnapshotOperationResultBytes
		}
		if len(nextPending) < 100 && (len(nextPending) == 0 || usedBytes+itemBytes <= budget) {
			nextPending[id] = res
			usedBytes += itemBytes
		} else {
			nextOverflow[id] = res
		}
	}

	a.pending = nextPending
	if len(nextOverflow) == 0 {
		delete(pendingOverflow, a)
	} else {
		pendingOverflow[a] = nextOverflow
	}
}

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
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			Proxy:               nil,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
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
				TLSClientConfig:     tc,
				Proxy:               nil,
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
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

	const (
		presignBatchMaxCount = 128
		presignBatchMaxBytes = 16 << 20
	)
	type pendingUpload struct {
		key  string
		blob []byte
	}
	var pending []pendingUpload
	var pendingBytes int64

	flushUploads := func(ctx context.Context) error {
		if len(pending) == 0 {
			return nil
		}
		items := make([]map[string]any, len(pending))
		for i, p := range pending {
			items[i] = map[string]any{"chunk_key": p.key, "size_bytes": int64(len(p.blob))}
		}
		reqBody, err := json.Marshal(map[string]any{
			"action":  "presign",
			"presign": items,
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
		if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Chunks) != len(pending) {
			return errors.New("invalid chunk presign response")
		}
		for i, p := range pending {
			u := resp.Chunks[i]
			if u.ChunkKey != p.key || u.Method != http.MethodPut {
				return errors.New("invalid chunk presign response")
			}
		}
		const uploadWorkers = 8
		workers := uploadWorkers
		if len(pending) < workers {
			workers = len(pending)
		}
		upCtx, cancelUp := context.WithCancel(ctx)
		defer cancelUp()
		jobs := make(chan int, len(pending))
		for i := range pending {
			jobs <- i
		}
		close(jobs)
		var firstErr error
		var errMu sync.Mutex
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if upCtx.Err() != nil {
						return
					}
					if _, err := tx.putBytes(upCtx, resp.Chunks[idx].URL, pending[idx].blob, "application/octet-stream"); err != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = err
							cancelUp()
						}
						errMu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
		pending = pending[:0]
		pendingBytes = 0
		return nil
	}

	presignAndUpload := func(ctx context.Context, chunkKey string, cipherBlob []byte) error {
		cp := make([]byte, len(cipherBlob))
		copy(cp, cipherBlob)
		pending = append(pending, pendingUpload{key: chunkKey, blob: cp})
		pendingBytes += int64(len(cp))
		if len(pending) >= presignBatchMaxCount || pendingBytes >= presignBatchMaxBytes {
			return flushUploads(ctx)
		}
		return nil
	}

	uploadManifest := func(ctx context.Context, rawManifest []byte) error {
		if err := flushUploads(ctx); err != nil {
			return err
		}
		_, err := tx.putBytes(ctx, c.SnapshotTicket.ManifestURL.URL, rawManifest, "application/json")
		return err
	}

	res, err := snapshot.Export(ctx, snapshot.ExportParams{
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
	if err != nil {
		return protocol.SnapshotOperationResult{}, err
	}

	// Register the full chunk inventory out-of-band in bounded pages (always
	// sending at least page 0 even for empty 0-chunk trees so retries cleanly
	// overwrite prior attempts' staged metadata, P2-1).
	total := len(res.Chunks)
	if total == 0 {
		regBody, err := json.Marshal(map[string]any{
			"action":          "register_chunks",
			"manifest_sha256": res.ManifestSHA256,
			"page":            0,
			"total_chunks":    0,
			"chunks":          []protocol.SnapshotChunkRef{},
		})
		if err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
		if _, err := tx.putBytes(ctx, sessionURL, regBody, "application/json"); err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
	}
	for page, start := 0, 0; start < total; page, start = page+1, start+chunkRegisterPageSize {
		end := start + chunkRegisterPageSize
		if end > total {
			end = total
		}
		regBody, err := json.Marshal(map[string]any{
			"action":          "register_chunks",
			"manifest_sha256": res.ManifestSHA256,
			"page":            page,
			"total_chunks":    total,
			"chunks":          res.Chunks[start:end],
		})
		if err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
		if _, err := tx.putBytes(ctx, sessionURL, regBody, "application/json"); err != nil {
			return protocol.SnapshotOperationResult{}, err
		}
	}

	return protocol.SnapshotOperationResult{
		SnapshotID:      res.SnapshotID,
		ManifestSHA256:  res.ManifestSHA256,
		PlainTreeSHA256: res.PlainTreeSHA256,
		LogicalBytes:    res.LogicalBytes,
		StoredBytes:     res.StoredBytes,
		ChunkCount:      0,
		Chunks:          nil,
	}, nil
}

func appendQueryParams(rawURL string, params map[string]string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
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
		DEKBundle   snapshot.DEKBundle `json:"dek_bundle"`
		TotalChunks int                `json:"total_chunks"`
	}
	if err := json.Unmarshal(keyRaw, &keyResp); err != nil {
		return errors.New("invalid restore key response")
	}

	if len(chunkURLs) < keyResp.TotalChunks {
		offset := 0
		for offset >= 0 && offset < keyResp.TotalChunks {
			pageURL, err := appendQueryParams(keyURL, map[string]string{
				"chunks": "1",
				"offset": strconv.Itoa(offset),
				"limit":  strconv.Itoa(restoreChunkURLPageSize),
			})
			if err != nil {
				return err
			}
			pageRaw, err := tx.getBytes(ctx, pageURL, 2<<20)
			if err != nil {
				return err
			}
			var pageResp struct {
				Chunks     []protocol.SnapshotPresignedURL `json:"chunks"`
				Total      int                             `json:"total"`
				NextOffset int                             `json:"next_offset"`
			}
			if err := json.Unmarshal(pageRaw, &pageResp); err != nil {
				return errors.New("invalid restore chunk URL page response")
			}
			if len(pageResp.Chunks) == 0 {
				break
			}
			for _, ch := range pageResp.Chunks {
				if ch.Method != http.MethodGet || ch.ChunkKey == "" || ch.URL == "" {
					return errors.New("invalid presigned chunk download entry")
				}
				chunkURLs[ch.ChunkKey] = ch.URL
			}
			if pageResp.NextOffset <= offset {
				break
			}
			offset = pageResp.NextOffset
		}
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
		VerifyExport: func(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
			return ws.ExportWorkspaceTree(ctx, c.Sandbox, emit)
		},
	}, func(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
		return ws.ImportWorkspaceTree(ctx, c.Sandbox, entries, open)
	})
}
