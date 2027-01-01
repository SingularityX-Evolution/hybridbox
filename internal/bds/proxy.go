package bds

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const MaxObjectBytes = maxObject
const LeaseHeader = "X-HBX-Volume-Lease"

// ProxyBackend uses a pinned transport supplied by the lease holder. Neither
// the proxy response nor the caller supplies a bucket URL or cloud credential.
type ProxyBackend struct {
	ManifestStore
	Path, Lease string
	Do          func(*http.Request) (*http.Response, error)
	Revoke      func()
}

var errProxy = errors.New("bds: scoped object request failed")

func (p *ProxyBackend) request(ctx context.Context, method string, k Digest, data []byte, interval string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, p.Path+"/"+hex.EncodeToString(k[:]), bytes.NewReader(data))
	if err != nil || p.Lease == "" || p.Do == nil {
		return nil, ErrRange
	}
	req.Header.Set(LeaseHeader, p.Lease)
	if originRequired(ctx) {
		req.Header.Set("Cache-Control", "no-cache")
	}
	if interval != "" {
		req.Header.Set("Range", "bytes="+interval)
	}
	if method == http.MethodPut {
		req.Header.Set("If-None-Match", "*")
	}
	resp, err := p.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w (%s transport)", errProxy, method)
	}
	fenced := resp.StatusCode == 403 || resp.StatusCode == 409 || resp.StatusCode == 401 || resp.StatusCode == 404
	if fenced && p.Revoke != nil {
		p.Revoke()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Preserve HTTP/1.1 connection reuse for small proxy errors.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	}
	if fenced {
		resp.Body.Close()
		return nil, ErrFenced
	}
	return resp, nil
}

func (p *ProxyBackend) Head(ctx context.Context, k Digest) (int64, error) {
	r, err := p.request(ctx, "HEAD", k, nil, "")
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusNoContent {
		return 0, os.ErrNotExist
	}
	if r.StatusCode != 200 || r.ContentLength <= 0 || r.ContentLength > maxObject {
		return 0, fmt.Errorf("%w (HEAD %d length %d)", errProxy, r.StatusCode, r.ContentLength)
	}
	return r.ContentLength, nil
}

// Parse one canonical, bounded Content-Range. The caller independently
// validates the total against its object or segment metadata.
func rangeTotal(h http.Header, interval string, end int64) (int64, error) {
	raw, ok := strings.CutPrefix(h.Get("Content-Range"), "bytes "+interval+"/")
	n, err := strconv.ParseInt(raw, 10, 64)
	if !ok || len(h.Values("Content-Range")) != 1 || err != nil ||
		n < end || n > maxObject || strconv.FormatInt(n, 10) != raw {
		return 0, ErrCorrupt
	}
	return n, nil
}

func (p *ProxyBackend) GetRange(ctx context.Context, k Digest, off, n int64) ([]byte, error) {
	return checkedRange(ctx, p, k, off, n)
}

func (p *ProxyBackend) GetRangeWithSize(ctx context.Context, k Digest, off, n int64) ([]byte, int64, error) {
	if off < 0 || n <= 0 || n > maxObject || off > maxObject-n {
		return nil, 0, ErrRange
	}
	interval := fmt.Sprintf("%d-%d", off, off+n-1)
	r, err := p.request(ctx, "GET", k, nil, interval)
	if err != nil {
		return nil, 0, err
	}
	defer r.Body.Close()
	if r.StatusCode != 206 || r.ContentLength != n || r.Header.Get("Content-Encoding") != "" {
		return nil, 0, fmt.Errorf("%w (GET %d length %d)", errProxy, r.StatusCode, r.ContentLength)
	}
	total, err := rangeTotal(r.Header, interval, off+n)
	if err != nil {
		return nil, 0, err
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, n+1))
	if err != nil || int64(len(data)) != n {
		return nil, 0, ErrCorrupt
	}
	return data, total, nil
}

func (p *ProxyBackend) PutImmutable(ctx context.Context, k Digest, data []byte) error {
	if len(data) == 0 || len(data) > maxObject || !equalHash(data, k) {
		return ErrCorrupt
	}
	r, err := p.request(ctx, "PUT", k, data, "")
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 204 {
		return fmt.Errorf("%w (PUT %d)", errProxy, r.StatusCode)
	}
	return nil
}
