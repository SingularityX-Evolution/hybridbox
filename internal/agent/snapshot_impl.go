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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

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
	// payload strictly below the 1 MiB server MaxBytesReader limit, verified on
	// the exact final marshaled Report wire bytes including Status, WarmPool,
	// CoWMode, Address, PeerKey, Results, and Observations (P2-1, P2-3).
	reportPayloadBudgetBytes = 768 << 10

	// errSnapshotAttemptSuperseded signals that the control plane has already
	// switched this export operation to a newer attempt (HTTP 409 snapshot_attempt_superseded).
	errSnapshotAttemptSuperseded = errors.New("snapshot export attempt superseded")

	// errSnapshotSettlementRetryable signals that attempt-attributed commit/fail
	// hit a transient network or 5xx error and remains persisted for idempotent retry (P2-1).
	errSnapshotSettlementRetryable = errors.New("snapshot settlement temporarily unavailable")
)

type snapshotSettledFailureError struct {
	Reason string
}

func (e *snapshotSettledFailureError) Error() string {
	if e.Reason != "" {
		return e.Reason
	}
	return "SnapshotCreateFailed"
}

// snapshotSettlementPersistenceError wraps local pending-settlement file
// load/write/rename/delete/sync errors so callers never swallow I/O or
// corruption errors and never falsely claim cross-restart retryability (P2-1).
type snapshotSettlementPersistenceError struct {
	Op    string
	Stage string
	Err   error
}

func (e *snapshotSettlementPersistenceError) Error() string {
	return fmt.Sprintf("pending snapshot settlement %s failed: %v", e.Op, e.Err)
}

func (e *snapshotSettlementPersistenceError) Unwrap() error {
	return e.Err
}

type settlementStageError struct {
	Stage string
	Err   error
}

func (e *settlementStageError) Error() string { return e.Err.Error() }
func (e *settlementStageError) Unwrap() error { return e.Err }

// publicSettlementPersistenceReason maps a local persistence error to a fixed
// public category/stage token for NodeStatus.Reason, stripping all local
// filesystem paths and os.PathError details (P2-2).
func publicSettlementPersistenceReason(err error) string {
	var stageErr *settlementStageError
	if errors.As(err, &stageErr) && stageErr.Stage != "" {
		return "SnapshotSettlementPersistenceError/" + stageErr.Stage
	}
	var persistErr *snapshotSettlementPersistenceError
	if errors.As(err, &persistErr) {
		switch persistErr.Stage {
		case "read", "write", "delete", "rename", "sync", "validate":
			return "SnapshotSettlementPersistenceError/" + persistErr.Stage
		}
		switch persistErr.Op {
		case "load":
			return "SnapshotSettlementPersistenceError/read"
		case "delete":
			return "SnapshotSettlementPersistenceError/delete"
		case "persist":
			return "SnapshotSettlementPersistenceError/write"
		case "validate":
			return "SnapshotSettlementPersistenceError/validate"
		}
	}
	return "SnapshotSettlementPersistenceError/storage"
}

type transferHTTPStatusError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *transferHTTPStatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("snapshot transfer rejected with status %d (%s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("snapshot transfer rejected with status %d", e.StatusCode)
}

func isRetryableOpenErr(ctx context.Context, err error) bool {
	if err == nil || errors.Is(err, errSnapshotAttemptSuperseded) || ctx.Err() != nil {
		return false
	}
	var httpErr *transferHTTPStatusError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode == http.StatusForbidden ||
			httpErr.StatusCode >= 500 ||
			httpErr.StatusCode == http.StatusTooManyRequests ||
			httpErr.StatusCode == http.StatusRequestTimeout
	}
	return true
}

func stripURLsFromText(s string) string {
	for {
		idx := strings.Index(s, "https://")
		if hIdx := strings.Index(s, "http://"); hIdx >= 0 && (idx < 0 || hIdx < idx) {
			idx = hIdx
		}
		if idx < 0 {
			break
		}
		end := idx
		for end < len(s) && s[end] != ' ' && s[end] != '\t' && s[end] != '\n' && s[end] != '\r' && s[end] != '"' && s[end] != '\'' {
			end++
		}
		s = s[:idx] + "<redacted-url>" + s[end:]
	}
	return s
}

func sanitizeSnapshotFailureReason(err error) string {
	if err == nil {
		return "SnapshotCreateFailed"
	}
	raw := stripURLsFromText(strings.TrimSpace(err.Error()))
	if idx := strings.Index(raw, "?tok="); idx >= 0 {
		raw = strings.TrimSpace(raw[:idx])
	}
	if idx := strings.Index(raw, "?sig="); idx >= 0 {
		raw = strings.TrimSpace(raw[:idx])
	}
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= 160 {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "SnapshotCreateFailed"
	}
	return out
}

const (
	pendingSettlementFile      = "snapshot-pending-settlements.json"
	pendingSettlementTmpPrefix = ".snapshot-settlement-"
	pendingSettlementTmpSuffix = ".tmp"
)

// pendingSnapshotSettlement stores ONLY ticketless settlement intent on disk.
// Transfer URLs and session tokens are strictly memory-only and NEVER persisted (P1-1).
type pendingSnapshotSettlement struct {
	OperationID string                            `json:"operation_id"`
	SnapshotID  string                            `json:"snapshot_id,omitempty"`
	AttemptID   string                            `json:"attempt_id"`
	Action      string                            `json:"action"` // "commit" or "fail"
	Reason      string                            `json:"reason,omitempty"`
	Snapshot    *protocol.SnapshotOperationResult `json:"snapshot,omitempty"`
}

var (
	pendingSettlementMu sync.Mutex

	// Bounded reconciliation budgets to protect managed-node 30s execution leases (P1-2).
	settlementReconcileMaxPerSync      = 2
	settlementReconcilePerReqTimeout   = 1200 * time.Millisecond
	settlementReconcileTotalBudget     = 2 * time.Second
	settlementReconcileBaseBackoff     = 2 * time.Second
	settlementReconcileMaxBackoff      = 60 * time.Second
	settlementReconcileNotFoundBackoff = 30 * time.Second
	settlementReconcileNow             = time.Now

	// Test hooks for deterministic fault injection and temp-file content inspection.
	pendingSettlementRename  = os.Rename
	pendingSettlementRemove  = os.Remove
	pendingSettlementSyncDir = syncSettlementDir
	onPendingSettlementWrite func(tmpPath string, raw []byte)
)

// validatePendingSettlementRecord enforces one shared record validity contract
// across load, put, and submit paths (P2-4). Commit records must carry a valid
// SnapshotOperationResult matching any present outer SnapshotID and expected
// command snapshot ID, while remaining backwards-compatible with legacy records
// that omit outer SnapshotID when Snapshot.SnapshotID is valid.
func validatePendingSettlementRecord(key string, rec pendingSnapshotSettlement, expectedSnapshotID string) error {
	if rec.OperationID == "" {
		return errors.New("missing operation_id in pending snapshot settlement")
	}
	if key == "" || rec.OperationID != key {
		return fmt.Errorf("pending snapshot settlement key %q does not match operation_id %q", key, rec.OperationID)
	}
	if rec.AttemptID == "" {
		return fmt.Errorf("missing attempt_id in pending snapshot settlement %q", rec.OperationID)
	}
	switch rec.Action {
	case "commit":
		if rec.Snapshot == nil {
			return fmt.Errorf("commit pending snapshot settlement %q missing snapshot summary", rec.OperationID)
		}
		if err := rec.Snapshot.Validate(); err != nil {
			return fmt.Errorf("invalid commit snapshot summary in %q: %w", rec.OperationID, err)
		}
		if rec.SnapshotID != "" && rec.Snapshot.SnapshotID != rec.SnapshotID {
			return fmt.Errorf("commit pending snapshot settlement %q snapshot_id mismatch (%q != %q)", rec.OperationID, rec.SnapshotID, rec.Snapshot.SnapshotID)
		}
		if expectedSnapshotID != "" && rec.Snapshot.SnapshotID != expectedSnapshotID {
			return fmt.Errorf("commit pending snapshot settlement %q snapshot_id %q does not match command %q", rec.OperationID, rec.Snapshot.SnapshotID, expectedSnapshotID)
		}
	case "fail":
		if expectedSnapshotID != "" && rec.SnapshotID != "" && rec.SnapshotID != expectedSnapshotID {
			return fmt.Errorf("fail pending snapshot settlement %q snapshot_id %q does not match command %q", rec.OperationID, rec.SnapshotID, expectedSnapshotID)
		}
	default:
		return fmt.Errorf("invalid action %q in pending snapshot settlement %q", rec.Action, rec.OperationID)
	}
	return nil
}

func syncSettlementDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// cleanupLegacyPendingSettlementTempFiles removes leftover .snapshot-settlement-*.tmp
// regular files from the managed journal directory during startup while holding
// the node state lock (P2-3). It strictly uses Lstat, refuses symlinks or
// non-regular files, never parses temp contents as durable intent, and fsyncs
// the directory when any temp file is removed.
func cleanupLegacyPendingSettlementTempFiles(dir string) error {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("scan journal dir for legacy settlement temp files: %w", err)
	}
	removed := false
	var cleanErr error
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, pendingSettlementTmpPrefix) || !strings.HasSuffix(name, pendingSettlementTmpSuffix) {
			continue
		}
		fullPath := filepath.Join(dir, name)
		st, err := os.Lstat(fullPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			cleanErr = fmt.Errorf("lstat legacy settlement temp file %q: %w", name, err)
			break
		}
		if !st.Mode().IsRegular() {
			cleanErr = fmt.Errorf("refusing non-regular legacy settlement temp path %q", name)
			break
		}
		if err := pendingSettlementRemove(fullPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			cleanErr = fmt.Errorf("remove legacy settlement temp file %q: %w", name, err)
			break
		}
		removed = true
	}
	if removed {
		if syncErr := pendingSettlementSyncDir(dir); syncErr != nil {
			return errors.Join(cleanErr, fmt.Errorf("sync journal dir after legacy temp cleanup: %w", syncErr))
		}
	}
	return cleanErr
}

// preparePendingSettlementStorage performs strictly local startup maintenance
// (legacy temp-file cleanup + formal file validation + legacy URL migration)
// without performing any remote network I/O (P1-1, P2-3).
func preparePendingSettlementStorage(dir string) error {
	if dir == "" {
		return nil
	}
	pendingSettlementMu.Lock()
	defer pendingSettlementMu.Unlock()
	if err := cleanupLegacyPendingSettlementTempFiles(dir); err != nil {
		return err
	}
	snapMap, needsMigration, err := loadPendingSettlementsMapStrict(dir)
	if err != nil {
		return err
	}
	if needsMigration {
		if err := savePendingSettlementsMap(dir, snapMap); err != nil {
			return err
		}
	}
	return nil
}

// loadPendingSettlementsMapStrict loads pending settlements strictly:
// ONLY os.ErrNotExist returns an empty map. Unreadable files, corrupt JSON,
// JSON null, non-object payloads, or invalid entries return an error without
// modifying the file on disk (P2-1, P2-4). Legacy files containing a "session_url"
// field are flagged with needsMigration=true and loaded without any URL (P1-1).
func loadPendingSettlementsMapStrict(dir string) (map[string]pendingSnapshotSettlement, bool, error) {
	out := map[string]pendingSnapshotSettlement{}
	if dir == "" {
		return out, false, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, pendingSettlementFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, false, nil
		}
		return nil, false, fmt.Errorf("read pending snapshot settlements: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return nil, false, errors.New("corrupt pending snapshot settlements: expected JSON object")
	}
	var rawEntries map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawEntries); err != nil {
		return nil, false, fmt.Errorf("decode pending snapshot settlements: %w", err)
	}
	if rawEntries == nil {
		return nil, false, errors.New("corrupt pending snapshot settlements: null map")
	}
	needsMigration := false
	for key, entryRaw := range rawEntries {
		entryTrim := bytes.TrimSpace(entryRaw)
		if len(entryTrim) == 0 || bytes.Equal(entryTrim, []byte("null")) || entryTrim[0] != '{' {
			return nil, false, fmt.Errorf("corrupt pending snapshot settlement entry %q", key)
		}
		var fieldMap map[string]json.RawMessage
		if err := json.Unmarshal(entryTrim, &fieldMap); err != nil {
			return nil, false, fmt.Errorf("decode pending snapshot settlement entry %q: %w", key, err)
		}
		if _, hasLegacyURL := fieldMap["session_url"]; hasLegacyURL {
			needsMigration = true
		}
		var rec pendingSnapshotSettlement
		if err := json.Unmarshal(entryTrim, &rec); err != nil {
			return nil, false, fmt.Errorf("decode pending snapshot settlement %q: %w", key, err)
		}
		if err := validatePendingSettlementRecord(key, rec, ""); err != nil {
			return nil, false, err
		}
		if rec.Action == "fail" && rec.Reason != "" {
			cleaned := sanitizeSnapshotFailureReason(errors.New(rec.Reason))
			if cleaned != rec.Reason {
				rec.Reason = cleaned
				needsMigration = true
			}
		}
		out[key] = rec
	}
	return out, needsMigration, nil
}

func savePendingSettlementsMap(dir string, m map[string]pendingSnapshotSettlement) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	target := filepath.Join(dir, pendingSettlementFile)
	if len(m) == 0 {
		err := pendingSettlementRemove(target)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return &settlementStageError{Stage: "delete", Err: err}
		}
		if err := pendingSettlementSyncDir(dir); err != nil {
			return &settlementStageError{Stage: "sync", Err: err}
		}
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return &settlementStageError{Stage: "write", Err: err}
	}
	tmp, err := os.CreateTemp(dir, pendingSettlementTmpPrefix+"*"+pendingSettlementTmpSuffix)
	if err != nil {
		return &settlementStageError{Stage: "write", Err: err}
	}
	tmpPath := tmp.Name()
	if onPendingSettlementWrite != nil {
		onPendingSettlementWrite(tmpPath, raw)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return &settlementStageError{Stage: "write", Err: err}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return &settlementStageError{Stage: "sync", Err: err}
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return &settlementStageError{Stage: "write", Err: err}
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return &settlementStageError{Stage: "write", Err: err}
	}
	if err := pendingSettlementRename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return &settlementStageError{Stage: "rename", Err: err}
	}
	if err := pendingSettlementSyncDir(dir); err != nil {
		return &settlementStageError{Stage: "sync", Err: err}
	}
	return nil
}

func putPendingSnapshotSettlement(dir string, rec pendingSnapshotSettlement) error {
	if err := validatePendingSettlementRecord(rec.OperationID, rec, ""); err != nil {
		return err
	}
	if rec.Action == "fail" && rec.Reason != "" {
		rec.Reason = sanitizeSnapshotFailureReason(errors.New(rec.Reason))
	}
	pendingSettlementMu.Lock()
	defer pendingSettlementMu.Unlock()
	m, _, err := loadPendingSettlementsMapStrict(dir)
	if err != nil {
		return err
	}
	m[rec.OperationID] = rec
	return savePendingSettlementsMap(dir, m)
}

func getPendingSnapshotSettlement(dir, opID string) (pendingSnapshotSettlement, bool, error) {
	pendingSettlementMu.Lock()
	defer pendingSettlementMu.Unlock()
	m, _, err := loadPendingSettlementsMapStrict(dir)
	if err != nil {
		return pendingSnapshotSettlement{}, false, err
	}
	rec, ok := m[opID]
	return rec, ok, nil
}

func deletePendingSnapshotSettlement(dir, opID, attemptID string) error {
	pendingSettlementMu.Lock()
	defer pendingSettlementMu.Unlock()
	m, _, err := loadPendingSettlementsMapStrict(dir)
	if err != nil {
		return err
	}
	if cur, ok := m[opID]; ok && (attemptID == "" || cur.AttemptID == attemptID) {
		delete(m, opID)
		return savePendingSettlementsMap(dir, m)
	}
	return nil
}

// deletePendingSnapshotSettlementTryLock performs non-blocking settlement
// cleanup for heartbeat reconciliation so a contended file lock yields
// immediately to heartbeat delivery instead of delaying lease renewal (P2-1).
func deletePendingSnapshotSettlementTryLock(dir, opID, attemptID string) (skipped bool, err error) {
	if !pendingSettlementMu.TryLock() {
		return true, nil
	}
	defer pendingSettlementMu.Unlock()
	m, _, err := loadPendingSettlementsMapStrict(dir)
	if err != nil {
		return false, err
	}
	if cur, ok := m[opID]; ok && (attemptID == "" || cur.AttemptID == attemptID) {
		delete(m, opID)
		return false, savePendingSettlementsMap(dir, m)
	}
	return false, nil
}

type nodeSettlementStatusResponse struct {
	OperationID string `json:"operation_id"`
	AttemptID   string `json:"attempt_id"`
	Settled     bool   `json:"settled"`
	Superseded  bool   `json:"superseded"`
	Terminal    bool   `json:"terminal"`
	Active      bool   `json:"active"`
	State       string `json:"state"`
	Reason      string `json:"reason"`
}

// classifySettlementStatus validates a strict consistent field matrix on GET
// /v1/snapshot-objects/settlements/{opID} responses (P2-2). Any contradictory
// flag combination, missing/unknown state, or partial confirmation is rejected
// so the Agent never deletes an unconfirmed original attempt.
func classifySettlementStatus(rec pendingSnapshotSettlement, status nodeSettlementStatusResponse) (string, error) {
	if status.OperationID != rec.OperationID || status.AttemptID != rec.AttemptID {
		return "", fmt.Errorf("settlement status identity mismatch for %s", rec.OperationID)
	}
	if status.Active && (status.Terminal || status.Settled || status.Superseded) {
		return "", fmt.Errorf("contradictory settlement status flags for %s", rec.OperationID)
	}
	validActiveState := func(s string) bool {
		return s == "pending" || s == "running" || s == "unknown"
	}
	validTerminalState := func(s string) bool {
		return s == "succeeded" || s == "failed" || s == "cancelled"
	}
	switch {
	case status.Settled:
		if !status.Terminal || status.Active || (status.State != "succeeded" && status.State != "failed") {
			return "", fmt.Errorf("inconsistent settled status for %s (terminal=%v active=%v state=%q)", rec.OperationID, status.Terminal, status.Active, status.State)
		}
		return "delete", nil
	case status.Superseded:
		if !status.Terminal || status.Active || (!validActiveState(status.State) && !validTerminalState(status.State)) {
			return "", fmt.Errorf("inconsistent superseded status for %s (terminal=%v active=%v state=%q)", rec.OperationID, status.Terminal, status.Active, status.State)
		}
		return "delete", nil
	case status.Terminal:
		if status.Active || !validTerminalState(status.State) {
			return "", fmt.Errorf("inconsistent terminal status for %s (active=%v state=%q)", rec.OperationID, status.Active, status.State)
		}
		return "delete", nil
	case status.Active:
		if !validActiveState(status.State) {
			return "", fmt.Errorf("inconsistent active status for %s (state=%q)", rec.OperationID, status.State)
		}
		return "active", nil
	default:
		return "", fmt.Errorf("unconfirmed settlement status for %s", rec.OperationID)
	}
}

type settlementBackoffEntry struct {
	Failures  int
	NextTryAt time.Time
	LastErr   string
	NotFound  bool
}

type settlementReconcileDiagnostics struct {
	LastLocalErr   error
	LastRemoteErr  error
	LocalErrCount  int
	RemoteErrCount int
	BackoffCount   int
}

type settlementReconcileState struct {
	mu             sync.Mutex
	cursor         string
	backoff        map[string]settlementBackoffEntry
	lastLocalErr   error
	lastRemoteErr  error
	localErrCount  int
	remoteErrCount int
	onError        func(localErr, remoteErr error)
}

func (a *agent) reconcileState() *settlementReconcileState {
	if rt := a.reportBudgetTransport(); rt != nil {
		return &rt.reconcile
	}
	return nil
}

func (a *agent) settlementDiagnostics() settlementReconcileDiagnostics {
	st := a.reconcileState()
	if st == nil {
		return settlementReconcileDiagnostics{}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return settlementReconcileDiagnostics{
		LastLocalErr:   st.lastLocalErr,
		LastRemoteErr:  st.lastRemoteErr,
		LocalErrCount:  st.localErrCount,
		RemoteErrCount: st.remoteErrCount,
		BackoffCount:   len(st.backoff),
	}
}

func (a *agent) setSettlementErrorHook(fn func(localErr, remoteErr error)) {
	a.installReportBudgetTransport()
	if st := a.reconcileState(); st != nil {
		st.mu.Lock()
		st.onError = fn
		st.mu.Unlock()
	}
}

func (a *agent) reconcilePendingSettlementsOnSync(ctx context.Context, status *protocol.NodeStatus) {
	if a == nil || a.journalDir == "" {
		return
	}
	localErr, remoteErr := a.reconcilePendingSettlements(ctx)
	if localErr != nil {
		fmt.Fprintf(os.Stderr, "pending snapshot settlement local error: %s\n", sanitizeSnapshotFailureReason(localErr))
		if status != nil {
			// P2-2: Publish ONLY a fixed public error category/stage in NodeStatus.Reason;
			// never expose local filesystem paths or os.PathError strings to project members.
			diag := publicSettlementPersistenceReason(localErr)
			if status.Reason == "" {
				status.Reason = diag
			} else if !strings.Contains(status.Reason, "SnapshotSettlementPersistenceError") {
				status.Reason = status.Reason + "; " + diag
			}
		}
	}
	if remoteErr != nil {
		fmt.Fprintf(os.Stderr, "pending snapshot settlement remote check deferred: %s\n", sanitizeSnapshotFailureReason(remoteErr))
	}
}

func nextSettlementBackoff(prev settlementBackoffEntry, notFound bool, now time.Time, errText string) settlementBackoffEntry {
	failures := prev.Failures + 1
	base := settlementReconcileBaseBackoff
	maxD := settlementReconcileMaxBackoff
	if notFound {
		base = settlementReconcileNotFoundBackoff
		maxD = 5 * time.Minute
	}
	delay := base
	for i := 1; i < failures && delay < maxD; i++ {
		delay *= 2
		if delay > maxD {
			delay = maxD
		}
	}
	return settlementBackoffEntry{
		Failures:  failures,
		NextTryAt: now.Add(delay),
		LastErr:   errText,
		NotFound:  notFound,
	}
}

// reconcilePendingSettlements performs strictly budgeted, cursor-rotating,
// per-operation backed-off reconciliation of ticketless pending settlements,
// returning separated (localErr, remoteErr) so startup and normal sync never
// confuse transient remote errors with local storage failures and never starve
// managed-node 30s execution leases (P1-1, P1-2, P2-1, P2-2).
func (a *agent) reconcilePendingSettlements(ctx context.Context) (localErr error, remoteErr error) {
	if a == nil || a.journalDir == "" {
		return nil, nil
	}
	// P2-1: Anchor the entire round budget AND check managed-node lease headroom
	// BEFORE acquiring any file lock or touching disk, so tight leases skip
	// immediately and never block heartbeat renewal.
	roundStart := time.Now()
	roundBudget := settlementReconcileTotalBudget
	if roundBudget <= 0 {
		roundBudget = 2 * time.Second
	}
	if a.cfg.Limits != nil {
		a.mu.RLock()
		lease := a.lease
		a.mu.RUnlock()
		if lease.Epoch > 0 && !lease.ExpiresAt.IsZero() {
			leaseLeft := time.Until(lease.ExpiresAt)
			if leaseLeft < 6*time.Second {
				return nil, nil
			}
			if capBudget := leaseLeft / 4; capBudget < roundBudget {
				roundBudget = capBudget
			}
		}
	}
	budgetDeadline := roundStart.Add(roundBudget)

	st := a.reconcileState()
	recordResult := func(lErr, rErr error) {
		if st == nil {
			return
		}
		st.mu.Lock()
		st.lastLocalErr = lErr
		st.lastRemoteErr = rErr
		if lErr != nil {
			st.localErrCount++
		}
		if rErr != nil {
			st.remoteErrCount++
		}
		cb := st.onError
		st.mu.Unlock()
		if cb != nil && (lErr != nil || rErr != nil) {
			cb(lErr, rErr)
		}
	}

	// Non-blocking lock check: if another goroutine currently holds the settlement
	// file lock, skip this reconciliation pass so heartbeat delivery is never stalled.
	if !pendingSettlementMu.TryLock() {
		return nil, nil
	}
	snapMap, needsMigration, err := loadPendingSettlementsMapStrict(a.journalDir)
	if err == nil && needsMigration {
		err = savePendingSettlementsMap(a.journalDir, snapMap)
	}
	pendingSettlementMu.Unlock()
	if err != nil {
		lErr := &snapshotSettlementPersistenceError{Op: "load", Stage: "read", Err: err}
		recordResult(lErr, nil)
		return lErr, nil
	}
	if len(snapMap) == 0 {
		if st != nil {
			st.mu.Lock()
			if len(st.backoff) > 0 {
				st.backoff = nil
			}
			st.cursor = ""
			st.mu.Unlock()
		}
		recordResult(nil, nil)
		return nil, nil
	}
	if a.control == nil {
		recordResult(nil, nil)
		return nil, nil
	}

	now := settlementReconcileNow()

	opIDs := make([]string, 0, len(snapMap))
	for opID := range snapMap {
		opIDs = append(opIDs, opID)
	}
	slices.Sort(opIDs)

	maxBatch := settlementReconcileMaxPerSync
	if maxBatch <= 0 {
		maxBatch = 1
	}

	// Select up to maxBatch due operations rotating from cursor (P1-2).
	var picked []string
	if st != nil {
		st.mu.Lock()
		if st.backoff != nil {
			for id := range st.backoff {
				if _, exists := snapMap[id]; !exists {
					delete(st.backoff, id)
				}
			}
		}
		startIdx := 0
		if st.cursor != "" {
			for i, id := range opIDs {
				if id > st.cursor {
					startIdx = i
					break
				}
			}
		}
		for i := 0; i < len(opIDs) && len(picked) < maxBatch; i++ {
			id := opIDs[(startIdx+i)%len(opIDs)]
			if st.backoff != nil {
				if ent, ok := st.backoff[id]; ok && now.Before(ent.NextTryAt) {
					continue
				}
			}
			picked = append(picked, id)
		}
		st.mu.Unlock()
	} else {
		for i := 0; i < len(opIDs) && i < maxBatch; i++ {
			picked = append(picked, opIDs[i])
		}
	}
	if len(picked) == 0 || time.Until(budgetDeadline) <= 0 {
		recordResult(nil, nil)
		return nil, nil
	}

	budgetCtx, cancelBudget := context.WithDeadline(ctx, budgetDeadline)
	defer cancelBudget()

	var localErrs []error
	var remoteErrs []error
	for _, opID := range picked {
		remaining := time.Until(budgetDeadline)
		if remaining <= 0 || budgetCtx.Err() != nil {
			break
		}
		if st != nil {
			st.mu.Lock()
			st.cursor = opID
			st.mu.Unlock()
		}
		perReq := settlementReconcilePerReqTimeout
		if perReq <= 0 || perReq > remaining {
			perReq = remaining
		}
		rec := snapMap[opID]
		reqCtx, cancelReq := context.WithTimeout(budgetCtx, perReq)
		var status nodeSettlementStatusResponse
		qPath := fmt.Sprintf("%ssettlements/%s?attempt_id=%s", snapshotObjectPathPref, url.PathEscape(rec.OperationID), url.QueryEscape(rec.AttemptID))
		callErr := a.control.Do(reqCtx, http.MethodGet, qPath, nil, &status, "")
		cancelReq()

		if callErr != nil {
			is404 := false
			var apiErr *client.Error
			if errors.As(callErr, &apiErr) && apiErr.Status == http.StatusNotFound {
				is404 = true
			}
			if st != nil {
				st.mu.Lock()
				if st.backoff == nil {
					st.backoff = make(map[string]settlementBackoffEntry)
				}
				st.backoff[opID] = nextSettlementBackoff(st.backoff[opID], is404, settlementReconcileNow(), sanitizeSnapshotFailureReason(callErr))
				st.mu.Unlock()
			}
			remoteErrs = append(remoteErrs, fmt.Errorf("check settlement status for %s: %w", rec.OperationID, callErr))
			continue
		}

		decision, cerr := classifySettlementStatus(rec, status)
		if cerr != nil {
			if st != nil {
				st.mu.Lock()
				if st.backoff == nil {
					st.backoff = make(map[string]settlementBackoffEntry)
				}
				st.backoff[opID] = nextSettlementBackoff(st.backoff[opID], false, settlementReconcileNow(), sanitizeSnapshotFailureReason(cerr))
				st.mu.Unlock()
			}
			remoteErrs = append(remoteErrs, cerr)
			continue
		}

		if decision == "delete" {
			if time.Until(budgetDeadline) <= 0 {
				break
			}
			skipped, derr := deletePendingSnapshotSettlementTryLock(a.journalDir, rec.OperationID, rec.AttemptID)
			if skipped {
				continue
			}
			if derr != nil {
				localErrs = append(localErrs, &snapshotSettlementPersistenceError{Op: "delete", Err: derr})
				continue
			}
			if st != nil {
				st.mu.Lock()
				delete(st.backoff, opID)
				st.mu.Unlock()
			}
			continue
		}

		// Active on control plane: retain ticketless intent for next poll's
		// fresh in-memory session ticket and reset any transient error backoff.
		if st != nil {
			st.mu.Lock()
			if st.backoff == nil {
				st.backoff = make(map[string]settlementBackoffEntry)
			}
			st.backoff[opID] = settlementBackoffEntry{
				Failures:  0,
				NextTryAt: settlementReconcileNow().Add(settlementReconcileBaseBackoff),
			}
			st.mu.Unlock()
		}
	}

	lErr := errors.Join(localErrs...)
	rErr := errors.Join(remoteErrs...)
	recordResult(lErr, rErr)
	return lErr, rErr
}

// flushPendingSnapshotSettlements performs local storage preparation and one
// bounded reconciliation pass, returning any local or remote errors joined.
func (a *agent) flushPendingSnapshotSettlements(ctx context.Context) error {
	if err := preparePendingSettlementStorage(a.journalDir); err != nil {
		return err
	}
	lErr, rErr := a.reconcilePendingSettlements(ctx)
	return errors.Join(lErr, rErr)
}

// sanitizeAndBudgetPending migrates legacy oversized inline snapshot results,
// cleans up legacy settlement temp files, and migrates legacy ticketed
// settlement files using STRICTLY local I/O (ZERO remote network requests).
// All remote settlement status reconciliation runs inside normal sync cycles
// so remote errors or single-item post-GET cleanup failures can never prevent
// Agent startup from reaching its first heartbeat (P1-1).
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

	if localPrepErr := preparePendingSettlementStorage(a.journalDir); localPrepErr != nil {
		return errors.Join(saveErr, &snapshotSettlementPersistenceError{Op: "prepare", Err: localPrepErr})
	}
	return saveErr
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

// installReportBudgetTransport installs a per-client reportBudgetRoundTripper
// idempotently on a.control without any process-global agent registry (P2-4).
func (a *agent) installReportBudgetTransport() {
	if a == nil || a.control == nil {
		return
	}
	if _, ok := a.control.Transport().(*reportBudgetRoundTripper); ok {
		return
	}
	a.control.WrapTransport(func(base http.RoundTripper) http.RoundTripper {
		return &reportBudgetRoundTripper{
			base:            base,
			pendingOverflow: make(map[string]protocol.OperationResult),
			obsOverflow:     make(map[string]protocol.Observation),
		}
	})
}

func (a *agent) reportBudgetTransport() *reportBudgetRoundTripper {
	if a == nil || a.control == nil {
		return nil
	}
	rt, _ := a.control.Transport().(*reportBudgetRoundTripper)
	return rt
}

type reportBudgetRoundTripper struct {
	base http.RoundTripper

	mu              sync.Mutex
	pendingOverflow map[string]protocol.OperationResult
	obsOverflow     map[string]protocol.Observation
	nextResStart    string
	nextObsStart    string
	obsTurn         bool

	reconcile settlementReconcileState
}

// CloseIdleConnections forwards idle connection teardown to the wrapped
// transport so device certificate renewal establishes a fresh TLS handshake
// while preserving any queued report overflow items (P1-3, P2-4).
func (rt *reportBudgetRoundTripper) CloseIdleConnections() {
	type closeIdler interface {
		CloseIdleConnections()
	}
	if ci, ok := rt.base.(closeIdler); ok {
		ci.CloseIdleConnections()
	}
}

func (rt *reportBudgetRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || req.URL == nil || req.URL.Path != "/v1/nodes/self/reports" || req.Body == nil {
		return rt.base.RoundTrip(req)
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}

	budget := reportPayloadBudgetBytes
	if budget <= 1024 {
		budget = 768 << 10
	}

	rt.mu.Lock()
	hasOverflow := len(rt.pendingOverflow) > 0 || len(rt.obsOverflow) > 0
	var snapPending map[string]protocol.OperationResult
	var snapObs map[string]protocol.Observation
	resStart := rt.nextResStart
	obsStart := rt.nextObsStart
	obsFirst := rt.obsTurn
	if hasOverflow {
		snapPending = make(map[string]protocol.OperationResult, len(rt.pendingOverflow))
		for k, v := range rt.pendingOverflow {
			snapPending[k] = v
		}
		snapObs = make(map[string]protocol.Observation, len(rt.obsOverflow))
		for k, v := range rt.obsOverflow {
			snapObs[k] = v
		}
	}
	rt.mu.Unlock()

	// Fast path: final wire payload already fits and there is no queued overflow.
	if len(raw) <= budget && !hasOverflow {
		reqCopy := req.Clone(req.Context())
		reqCopy.Body = io.NopCloser(bytes.NewReader(raw))
		reqCopy.ContentLength = int64(len(raw))
		reqCopy.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(raw)), nil
		}
		return rt.base.RoundTrip(reqCopy)
	}

	var rep protocol.Report
	if uerr := json.Unmarshal(raw, &rep); uerr != nil {
		return nil, fmt.Errorf("decode agent report for budgeting: %w", uerr)
	}

	// Merge overflow with freshly built report items (newer items from rep win).
	allResults := make(map[string]protocol.OperationResult, len(snapPending)+len(rep.Results))
	for id, v := range snapPending {
		v, _ = migrateOversizedSnapshotResult(v)
		allResults[id] = v
	}
	for _, v := range rep.Results {
		v, _ = migrateOversizedSnapshotResult(v)
		allResults[v.OperationID] = v
	}
	allObs := make(map[string]protocol.Observation, len(snapObs)+len(rep.Observations))
	for id, v := range snapObs {
		allObs[id] = v
	}
	for _, v := range rep.Observations {
		allObs[v.SandboxID] = v
	}

	_, trimmedRaw, sentRes, sentObs, nextResStart, nextObsStart, merr := packReportToBudget(rep, allResults, allObs, budget, resStart, obsStart, obsFirst)
	if merr != nil {
		// P2-3: Never transmit an oversized report or falsely acknowledge queued items!
		return nil, merr
	}

	reqCopy := req.Clone(req.Context())
	reqCopy.Body = io.NopCloser(bytes.NewReader(trimmedRaw))
	reqCopy.ContentLength = int64(len(trimmedRaw))
	reqCopy.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(trimmedRaw)), nil
	}
	resp, err := rt.base.RoundTrip(reqCopy)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Commit ONLY items actually sent in trimmedRaw; retain unsent items in
		// overflow so agent.go's post-send map cleanup never drops trimmed items,
		// and advance fair start cursors to the first skipped fittable item (P2-2).
		rt.mu.Lock()
		nextRes := make(map[string]protocol.OperationResult)
		for id, v := range allResults {
			if !sentRes[id] {
				nextRes[id] = v
			}
		}
		rt.pendingOverflow = nextRes

		nextObs := make(map[string]protocol.Observation)
		for id, v := range allObs {
			if !sentObs[id] {
				nextObs[id] = v
			}
		}
		rt.obsOverflow = nextObs
		rt.nextResStart = nextResStart
		rt.nextObsStart = nextObsStart
		if len(nextRes) > 0 || len(nextObs) > 0 {
			rt.obsTurn = !obsFirst
		} else {
			rt.obsTurn = false
		}
		rt.mu.Unlock()
	}
	return resp, nil
}

// rotateFromStart returns sortedIDs rotated so IDs >= startID come first,
// followed by IDs < startID. Starting the next round at the FIRST skipped
// fittable item prevents small-large-small starvation (P2-2).
func rotateFromStart(sortedIDs []string, startID string) []string {
	if startID == "" || len(sortedIDs) <= 1 {
		return sortedIDs
	}
	idx := len(sortedIDs)
	for i, id := range sortedIDs {
		if id >= startID {
			idx = i
			break
		}
	}
	if idx == 0 || idx == len(sortedIDs) {
		return sortedIDs
	}
	out := make([]string, 0, len(sortedIDs))
	out = append(out, sortedIDs[idx:]...)
	out = append(out, sortedIDs[:idx]...)
	return out
}

// packReportToBudget jointly packs Results and Observations into the exact final
// marshaled Report JSON wire budget (including Status, WarmPool, CoWMode, Address,
// PeerKey, and Capabilities) using starvation-free first-skipped-item cursor
// rotation (P2-2) and a hard base-body guard that never returns an oversized payload (P2-3).
func packReportToBudget(
	orig protocol.Report,
	allResults map[string]protocol.OperationResult,
	allObs map[string]protocol.Observation,
	budget int,
	resStart string,
	obsStart string,
	obsFirst bool,
) (protocol.Report, []byte, map[string]bool, map[string]bool, string, string, error) {
	baseRep := orig
	baseRep.Results = nil
	baseRep.Observations = nil
	baseRaw, err := json.Marshal(baseRep)
	if err != nil {
		return orig, nil, nil, nil, "", "", err
	}
	// P2-3: If the base report itself exceeds budget, first drop optional WarmPool
	// detail; if still over budget, fail closed rather than sending an oversized body.
	if len(baseRaw) > budget && baseRep.Status != nil && baseRep.Status.WarmPool != nil {
		stCopy := *baseRep.Status
		stCopy.WarmPool = nil
		baseRep.Status = &stCopy
		baseRaw, err = json.Marshal(baseRep)
		if err != nil {
			return orig, nil, nil, nil, "", "", err
		}
	}
	if len(baseRaw) > budget {
		return orig, nil, nil, nil, "", "", fmt.Errorf("agent report base payload (%d bytes) exceeds byte budget (%d)", len(baseRaw), budget)
	}

	resIDs := make([]string, 0, len(allResults))
	for id := range allResults {
		resIDs = append(resIDs, id)
	}
	slices.Sort(resIDs)
	resIDs = rotateFromStart(resIDs, resStart)

	obsIDs := make([]string, 0, len(allObs))
	for id := range allObs {
		obsIDs = append(obsIDs, id)
	}
	slices.Sort(obsIDs)
	obsIDs = rotateFromStart(obsIDs, obsStart)

	resRawLen := make(map[string]int, len(resIDs))
	for _, id := range resIDs {
		b, merr := json.Marshal(allResults[id])
		if merr != nil {
			resRawLen[id] = budget + 1
		} else {
			resRawLen[id] = len(b)
		}
	}
	obsRawLen := make(map[string]int, len(obsIDs))
	for _, id := range obsIDs {
		b, merr := json.Marshal(allObs[id])
		if merr != nil {
			obsRawLen[id] = budget + 1
		} else {
			obsRawLen[id] = len(b)
		}
	}

	// P2-2: Exact JSON incremental byte accounting for optional "results":[] (12B + comma)
	// and "observations":[] (17B + comma) instead of a fixed 40B overestimate!
	baseHasFields := len(baseRaw) > 2
	const (
		resFieldBase = 12 // "results":[]
		obsFieldBase = 17 // "observations":[]
	)
	resDelta := func(rawLen int, currentResCount int, hasAnyField bool) int {
		if currentResCount > 0 {
			return 1 + rawLen // "," + item
		}
		comma := 0
		if hasAnyField {
			comma = 1
		}
		return comma + resFieldBase + rawLen
	}
	obsDelta := func(rawLen int, currentObsCount int, hasAnyField bool) int {
		if currentObsCount > 0 {
			return 1 + rawLen
		}
		comma := 0
		if hasAnyField {
			comma = 1
		}
		return comma + obsFieldBase + rawLen
	}
	singleResFits := func(id string) bool {
		return len(baseRaw)+resDelta(resRawLen[id], 0, baseHasFields) <= budget
	}
	singleObsFits := func(id string) bool {
		return len(baseRaw)+obsDelta(obsRawLen[id], 0, baseHasFields) <= budget
	}

	usedBytes := len(baseRaw)
	hasAnyField := baseHasFields
	avail := budget - usedBytes
	if avail < 0 {
		avail = 0
	}
	primaryLimit := budget
	if len(obsIDs) > 0 && len(resIDs) > 0 {
		primaryLimit = usedBytes + (avail*2)/3
	}

	sentRes := make(map[string]bool)
	sentObs := make(map[string]bool)
	keptRes := make([]protocol.OperationResult, 0, min(len(resIDs), 100))
	keptObs := make([]protocol.Observation, 0, min(len(obsIDs), 1000))

	packResults := func(limit int, allowSingle bool) {
		for _, id := range resIDs {
			if len(keptRes) >= 100 {
				break
			}
			if sentRes[id] {
				continue
			}
			delta := resDelta(resRawLen[id], len(keptRes), hasAnyField)
			if usedBytes+delta <= limit || (allowSingle && len(keptRes) == 0 && usedBytes+delta <= budget) {
				keptRes = append(keptRes, allResults[id])
				sentRes[id] = true
				usedBytes += delta
				hasAnyField = true
			}
		}
	}
	packObs := func(limit int, allowSingle bool) {
		for _, id := range obsIDs {
			if len(keptObs) >= 1000 {
				break
			}
			if sentObs[id] {
				continue
			}
			obs := allObs[id]
			delta := obsDelta(obsRawLen[id], len(keptObs), hasAnyField)
			if usedBytes+delta <= limit || (allowSingle && len(keptObs) == 0 && usedBytes+delta <= budget) {
				keptObs = append(keptObs, obs)
				sentObs[id] = true
				usedBytes += delta
				hasAnyField = true
				continue
			}
			if len(keptObs) == 0 && len(keptRes) == 0 && obs.Workload != nil && len(obs.Workload.Processes) > 0 {
				trimmed := obs
				wlCopy := *obs.Workload
				wlCopy.Processes = nil
				trimmed.Workload = &wlCopy
				if tb, terr := json.Marshal(trimmed); terr == nil {
					tDelta := obsDelta(len(tb), 0, hasAnyField)
					if usedBytes+tDelta <= budget {
						keptObs = append(keptObs, trimmed)
						sentObs[id] = true
						usedBytes += tDelta
						hasAnyField = true
					}
				}
			}
		}
	}

	if obsFirst && len(obsIDs) > 0 {
		packObs(primaryLimit, true)
		packResults(budget, false)
		packObs(budget, false)
	} else {
		packResults(primaryLimit, true)
		packObs(budget, false)
		packResults(budget, false)
	}

	// P2-2: No-progress exact-marshal fallback: if nothing packed yet, probe the first
	// rotated item using real json.Marshal so any item that truly fits <= budget is sent!
	if len(keptRes) == 0 && len(keptObs) == 0 {
		tryExactRes := func() bool {
			for _, id := range resIDs {
				cand := baseRep
				cand.Results = []protocol.OperationResult{allResults[id]}
				if cb, cerr := json.Marshal(cand); cerr == nil && len(cb) <= budget {
					keptRes = cand.Results
					sentRes[id] = true
					return true
				}
			}
			return false
		}
		tryExactObs := func() bool {
			for _, id := range obsIDs {
				cand := baseRep
				cand.Observations = []protocol.Observation{allObs[id]}
				if cb, cerr := json.Marshal(cand); cerr == nil && len(cb) <= budget {
					keptObs = cand.Observations
					sentObs[id] = true
					return true
				}
			}
			return false
		}
		if obsFirst {
			if !tryExactObs() {
				_ = tryExactRes()
			}
		} else {
			if !tryExactRes() {
				_ = tryExactObs()
			}
		}
	}

	out := baseRep
	out.Results = keptRes
	out.Observations = keptObs
	outRaw, err := json.Marshal(out)
	if err != nil {
		return orig, nil, nil, nil, "", "", err
	}
	// Exact final wire-size guard: pop from tail until strictly <= budget.
	for len(outRaw) > budget && (len(out.Observations) > 0 || len(out.Results) > 0) {
		if len(out.Observations) > 0 {
			last := out.Observations[len(out.Observations)-1]
			out.Observations = out.Observations[:len(out.Observations)-1]
			delete(sentObs, last.SandboxID)
		} else {
			last := out.Results[len(out.Results)-1]
			out.Results = out.Results[:len(out.Results)-1]
			delete(sentRes, last.OperationID)
		}
		outRaw, err = json.Marshal(out)
		if err != nil {
			return orig, nil, nil, nil, "", "", err
		}
	}
	if len(outRaw) > budget {
		return orig, nil, nil, nil, "", "", fmt.Errorf("agent report (%d bytes) still exceeds byte budget (%d)", len(outRaw), budget)
	}
	// P2-2: Choose the FIRST skipped fittable item in rotated order as nextStart
	// using the EXACT single-item wire size so borderline items NEVER starve!
	var nextResStart, nextObsStart string
	for _, id := range resIDs {
		if !sentRes[id] && singleResFits(id) {
			nextResStart = id
			break
		}
	}
	for _, id := range obsIDs {
		if !sentObs[id] && singleObsFits(id) {
			nextObsStart = id
			break
		}
	}
	return out, outRaw, sentRes, sentObs, nextResStart, nextObsStart, nil
}

func (a *agent) pendingTotalCount() int {
	a.mu.Lock()
	n := len(a.pending)
	a.mu.Unlock()
	if rt := a.reportBudgetTransport(); rt != nil {
		rt.mu.Lock()
		n += len(rt.pendingOverflow)
		rt.mu.Unlock()
	}
	return n
}

func (a *agent) observationsTotalCount() int {
	a.mu.Lock()
	n := len(a.observations)
	a.mu.Unlock()
	if rt := a.reportBudgetTransport(); rt != nil {
		rt.mu.Lock()
		n += len(rt.obsOverflow)
		rt.mu.Unlock()
	}
	return n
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
		var apiErr protocol.APIError
		_ = json.Unmarshal(body, &apiErr)
		if resp.StatusCode == http.StatusConflict && apiErr.Code == "snapshot_attempt_superseded" {
			return nil, errSnapshotAttemptSuperseded
		}
		return nil, &transferHTTPStatusError{
			StatusCode: resp.StatusCode,
			Code:       apiErr.Code,
			Message:    apiErr.Message,
		}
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

func submitPendingSettlement(
	ctx context.Context,
	journalDir string,
	tx *transferTransport,
	sessionURL string,
	rec pendingSnapshotSettlement,
) (string, string, error) {
	// Shared strict validation before persisting or sending any PUT (P2-4).
	if err := validatePendingSettlementRecord(rec.OperationID, rec, ""); err != nil {
		return "", "", &snapshotSettlementPersistenceError{Op: "validate", Err: err}
	}
	// Persist ticketless intent BEFORE attempting network I/O. If durability
	// fails, surface the storage error immediately and never claim cross-restart
	// retryability (P1-1, P2-1).
	if err := putPendingSnapshotSettlement(journalDir, rec); err != nil {
		return "", "", &snapshotSettlementPersistenceError{Op: "persist", Err: err}
	}
	payload := map[string]any{
		"action":     rec.Action,
		"attempt_id": rec.AttemptID,
	}
	if rec.Action == "fail" {
		payload["reason"] = rec.Reason
	} else if rec.Action == "commit" && rec.Snapshot != nil {
		payload["snapshot"] = rec.Snapshot
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	raw, err := tx.putBytes(ctx, sessionURL, body, "application/json")
	if err == nil {
		var resp struct {
			Settled bool   `json:"settled"`
			State   string `json:"state"`
			Reason  string `json:"reason"`
		}
		// P1-2: Require a complete, valid JSON confirmation with settled==true
		// and a known terminal state ("succeeded"|"failed") before deleting the
		// pending record or ending retry. Empty 2xx, malformed JSON, settled!=true,
		// or unknown states stay pending for retry!
		if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &resp) != nil || !resp.Settled || (resp.State != "succeeded" && resp.State != "failed") {
			return "", "", errSnapshotSettlementRetryable
		}
		if derr := deletePendingSnapshotSettlement(journalDir, rec.OperationID, rec.AttemptID); derr != nil {
			return "", "", &snapshotSettlementPersistenceError{Op: "delete", Err: derr}
		}
		return resp.State, resp.Reason, nil
	}
	// P2-1: Never drop persisted settlement intent when an in-flight request is
	// cancelled mid-way; keep it on disk for subsequent confirmation or retry.
	if ctx.Err() != nil {
		return "", "", errSnapshotSettlementRetryable
	}
	if errors.Is(err, errSnapshotAttemptSuperseded) {
		if derr := deletePendingSnapshotSettlement(journalDir, rec.OperationID, rec.AttemptID); derr != nil {
			return "", "", &snapshotSettlementPersistenceError{Op: "delete", Err: derr}
		}
		return "", "", errSnapshotAttemptSuperseded
	}
	var httpErr *transferHTTPStatusError
	if errors.As(err, &httpErr) {
		if httpErr.StatusCode == http.StatusConflict && (httpErr.Code == "snapshot_conflict" || httpErr.Code == "snapshot_operation_timed_out") {
			if derr := deletePendingSnapshotSettlement(journalDir, rec.OperationID, rec.AttemptID); derr != nil {
				return "", "", &snapshotSettlementPersistenceError{Op: "delete", Err: derr}
			}
			return "failed", httpErr.Code, nil
		}
	}
	// P1-2: Any unconfirmed failure (including 403 expired/restarted session,
	// 5xx, 429, 408, or network transport errors) retains the ticketless pending
	// record so the next poll's fresh in-memory session URL or normal-sync
	// authoritative status check finishes settlement without short-circuiting.
	return "", "", errSnapshotSettlementRetryable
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

	// P1-2, P2-1 & P2-4: Before opening a new attempt, strictly load and validate
	// any persisted ticketless settlement against the current command snapshot ID.
	// Never swallow corrupt/unreadable/mismatched records or silently open a new attempt!
	prev, ok, perr := getPendingSnapshotSettlement(a.journalDir, c.Operation.ID)
	if perr != nil {
		return protocol.SnapshotOperationResult{}, &snapshotSettlementPersistenceError{Op: "load", Err: perr}
	}
	if ok {
		if verr := validatePendingSettlementRecord(c.Operation.ID, prev, c.Snapshot.SnapshotID); verr != nil {
			return protocol.SnapshotOperationResult{}, &snapshotSettlementPersistenceError{Op: "validate", Err: verr}
		}
		st, reason, serr := submitPendingSettlement(ctx, a.journalDir, tx, sessionURL, prev)
		if serr != nil {
			return protocol.SnapshotOperationResult{}, serr
		}
		if st == "succeeded" {
			if prev.Snapshot != nil {
				return *prev.Snapshot, nil
			}
			return protocol.SnapshotOperationResult{SnapshotID: c.Snapshot.SnapshotID}, nil
		}
		return protocol.SnapshotOperationResult{}, &snapshotSettledFailureError{Reason: reason}
	}

	openReq, _ := json.Marshal(map[string]string{"action": "open"})
	openRaw, err := tx.putBytes(ctx, sessionURL, openReq, "application/json")
	if err != nil {
		if isRetryableOpenErr(ctx, err) {
			return protocol.SnapshotOperationResult{}, errSnapshotSettlementRetryable
		}
		return protocol.SnapshotOperationResult{}, err
	}
	var sessionInfo struct {
		DEKBundle        snapshot.DEKBundle             `json:"dek_bundle"`
		ProjectScopeHMAC string                         `json:"project_scope_hmac"`
		ChunkPrefix      string                         `json:"chunk_prefix"`
		AttemptID        string                         `json:"attempt_id"`
		ManifestURL      *protocol.SnapshotPresignedURL `json:"manifest_url"`
		ManifestKey      string                         `json:"manifest_key"`
	}
	if err := json.Unmarshal(openRaw, &sessionInfo); err != nil {
		return protocol.SnapshotOperationResult{}, errors.New("invalid snapshot session response")
	}
	if sessionInfo.AttemptID == "" || sessionInfo.ManifestURL == nil || sessionInfo.ManifestURL.URL == "" || sessionInfo.ManifestURL.Method != http.MethodPut {
		return protocol.SnapshotOperationResult{}, errors.New("snapshot session missing attempt_id or attempt-exclusive manifest upload URL")
	}

	// P1-2 & P2-1: Settle genuine export failures via attempt-attributed action="fail"
	// carrying explicit attempt_id, persisting ticketless intent so 403/5xx/network
	// failures retry idempotently with a fresh in-memory session URL!
	failAttempt := func(err error) (protocol.SnapshotOperationResult, error) {
		if errors.Is(err, errSnapshotAttemptSuperseded) {
			return protocol.SnapshotOperationResult{}, errSnapshotAttemptSuperseded
		}
		if ctx.Err() != nil {
			return protocol.SnapshotOperationResult{}, err
		}
		reason := sanitizeSnapshotFailureReason(err)
		st, settledReason, serr := submitPendingSettlement(ctx, a.journalDir, tx, sessionURL, pendingSnapshotSettlement{
			OperationID: c.Operation.ID,
			SnapshotID:  c.Snapshot.SnapshotID,
			AttemptID:   sessionInfo.AttemptID,
			Action:      "fail",
			Reason:      reason,
		})
		if serr != nil {
			return protocol.SnapshotOperationResult{}, serr
		}
		if st == "succeeded" {
			return protocol.SnapshotOperationResult{SnapshotID: c.Snapshot.SnapshotID}, nil
		}
		if settledReason == "" {
			settledReason = reason
		}
		return protocol.SnapshotOperationResult{}, &snapshotSettledFailureError{Reason: settledReason}
	}

	var parentEnv *snapshot.ManifestEnvelope
	if c.SnapshotTicket.ParentManifestURL != nil {
		rawParent, err := tx.getBytes(ctx, c.SnapshotTicket.ParentManifestURL.URL, snapshot.MaxManifestBytes)
		if err != nil {
			return failAttempt(err)
		}
		env, err := snapshot.ParseVerifiedManifest(rawParent, c.SnapshotTicket.ParentManifestSHA256)
		if err != nil {
			return failAttempt(err)
		}
		if env.Manifest.Project != c.Snapshot.Project || env.Manifest.SnapshotID != c.Snapshot.ParentSnapshotID {
			return failAttempt(errors.New("parent snapshot manifest scope mismatch"))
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
			"action":     "presign",
			"attempt_id": sessionInfo.AttemptID,
			"presign":    items,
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
		_, err := tx.putBytes(ctx, sessionInfo.ManifestURL.URL, rawManifest, "application/json")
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
		return failAttempt(err)
	}

	// Register the full chunk inventory out-of-band in bounded pages (always
	// sending at least page 0 even for empty 0-chunk trees so retries cleanly
	// overwrite prior attempts' staged metadata, P2-1).
	total := len(res.Chunks)
	if total == 0 {
		regBody, err := json.Marshal(map[string]any{
			"action":          "register_chunks",
			"attempt_id":      sessionInfo.AttemptID,
			"manifest_sha256": res.ManifestSHA256,
			"page":            0,
			"total_chunks":    0,
			"chunks":          []protocol.SnapshotChunkRef{},
		})
		if err != nil {
			return failAttempt(err)
		}
		if _, err := tx.putBytes(ctx, sessionURL, regBody, "application/json"); err != nil {
			return failAttempt(err)
		}
	}
	for page, start := 0, 0; start < total; page, start = page+1, start+chunkRegisterPageSize {
		end := start + chunkRegisterPageSize
		if end > total {
			end = total
		}
		regBody, err := json.Marshal(map[string]any{
			"action":          "register_chunks",
			"attempt_id":      sessionInfo.AttemptID,
			"manifest_sha256": res.ManifestSHA256,
			"page":            page,
			"total_chunks":    total,
			"chunks":          res.Chunks[start:end],
		})
		if err != nil {
			return failAttempt(err)
		}
		if _, err := tx.putBytes(ctx, sessionURL, regBody, "application/json"); err != nil {
			return failAttempt(err)
		}
	}

	summary := protocol.SnapshotOperationResult{
		SnapshotID:      res.SnapshotID,
		ManifestSHA256:  res.ManifestSHA256,
		PlainTreeSHA256: res.PlainTreeSHA256,
		LogicalBytes:    res.LogicalBytes,
		StoredBytes:     res.StoredBytes,
		ChunkCount:      0,
		Chunks:          nil,
	}
	// P1-2 & P2-1: Atomically settle commit via attempt-attributed action="commit"!
	st, reason, cerr := submitPendingSettlement(ctx, a.journalDir, tx, sessionURL, pendingSnapshotSettlement{
		OperationID: c.Operation.ID,
		SnapshotID:  c.Snapshot.SnapshotID,
		AttemptID:   sessionInfo.AttemptID,
		Action:      "commit",
		Snapshot:    &summary,
	})
	if cerr != nil {
		return protocol.SnapshotOperationResult{}, cerr
	}
	if st == "failed" {
		return protocol.SnapshotOperationResult{}, &snapshotSettledFailureError{Reason: reason}
	}
	return summary, nil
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
