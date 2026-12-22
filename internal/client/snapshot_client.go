package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// SnapshotCreateResponse is returned by POST /v1/sandboxes/{id}/snapshots.
type SnapshotCreateResponse struct {
	Operation  protocol.Operation `json:"operation"`
	Snapshot   protocol.Snapshot  `json:"snapshot"`
	SnapshotID string             `json:"snapshot_id"`
}

// CreateSnapshot schedules an asynchronous Type A workspace snapshot for sandboxID.
func (c *Client) CreateSnapshot(ctx context.Context, sandboxID string, req protocol.SnapshotCreateRequest, idempotencyKey string) (SnapshotCreateResponse, error) {
	if !protocol.ValidID(sandboxID) {
		return SnapshotCreateResponse{}, errors.New("invalid sandbox ID")
	}
	if req.ParentSnapshotID != "" && !protocol.ValidID(req.ParentSnapshotID) {
		return SnapshotCreateResponse{}, errors.New("invalid parent snapshot ID")
	}
	var out SnapshotCreateResponse
	err := c.Do(ctx, http.MethodPost, "/v1/sandboxes/"+sandboxID+"/snapshots", req, &out, idempotencyKey)
	return out, err
}

// ListSnapshots lists visible snapshots in the current project, optionally filtered by sandboxID.
func (c *Client) ListSnapshots(ctx context.Context, sandboxID string) ([]protocol.Snapshot, error) {
	path := "/v1/snapshots"
	if sandboxID != "" {
		if !protocol.ValidID(sandboxID) {
			return nil, errors.New("invalid sandbox ID")
		}
		q := url.Values{}
		q.Set("sandbox_id", sandboxID)
		path += "?" + q.Encode()
	}
	var out []protocol.Snapshot
	if err := c.Do(ctx, http.MethodGet, path, nil, &out, ""); err != nil {
		return nil, err
	}
	return out, nil
}

// GetSnapshot returns metadata for one visible snapshot.
func (c *Client) GetSnapshot(ctx context.Context, snapshotID string) (protocol.Snapshot, error) {
	if !protocol.ValidID(snapshotID) {
		return protocol.Snapshot{}, errors.New("invalid snapshot ID")
	}
	var out protocol.Snapshot
	err := c.Do(ctx, http.MethodGet, "/v1/snapshots/"+snapshotID, nil, &out, "")
	return out, err
}

// DeleteSnapshot soft-deletes a snapshot and schedules reference-counted chunk GC.
func (c *Client) DeleteSnapshot(ctx context.Context, snapshotID string) (protocol.Snapshot, error) {
	if !protocol.ValidID(snapshotID) {
		return protocol.Snapshot{}, errors.New("invalid snapshot ID")
	}
	var out protocol.Snapshot
	err := c.Do(ctx, http.MethodDelete, "/v1/snapshots/"+snapshotID, nil, &out, "")
	return out, err
}

// Transport returns the client's current HTTP RoundTripper.
func (c *Client) Transport() http.RoundTripper {
	if c == nil || c.http == nil {
		return nil
	}
	return c.http.Transport
}

// WrapTransport wraps the client's underlying HTTP RoundTripper for pre-send request shaping.
func (c *Client) WrapTransport(wrap func(http.RoundTripper) http.RoundTripper) {
	if c == nil || c.http == nil || wrap == nil {
		return
	}
	base := c.http.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.http.Transport = wrap(base)
}
