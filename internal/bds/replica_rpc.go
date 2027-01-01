package bds

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultMaxReplicaRTT = 2 * time.Millisecond
	replicaBatch         = 4 << 20
	// A single unaligned maximum-size mutation must remain one BDS1 frame.
	replicaMaxBody = MaxRequest + PageSize + frameOverhead + 4
	replicaPath    = "/v1/bds/replica/"
	replicaMagic   = "BDSRPC01"
)

var ErrReplica = errors.New("bds: WAL replica unavailable")

type replicaPoint struct {
	Seq   uint64
	Chain Digest
}

func (p replicaPoint) valid() bool {
	return (p.Seq == 0) == (p.Chain == (Digest{}))
}

const (
	opProbe = iota + 1
	opFence
	opAppend
	opRead
	opTrim
)

var replicaOps = [...]string{"", "probe", "fence", "append", "read", "trim"}

// The checked header binds the operation, destination and exact payload.
// Each response commits to the whole request header, including a fresh nonce.
type replicaRequest struct {
	Magic       [8]byte
	Op, Init    uint8
	Nonce       [16]byte
	Store, ID   Digest
	Size, Epoch uint64
	Start, End  replicaPoint
	Origin      Digest // authoritative hash at Start.Seq before epoch translation
	Offset      int64
	Payload     Digest
}

type replicaReply struct {
	Request, Store Digest
	Tip            replicaPoint
	Bytes          int64 // total retained stream length at Fence
	Payload        Digest
}

func readReplicaMessage(r io.Reader, size int64, header any, limit int64) ([]byte, error) {
	n := int64(binary.Size(header) + sha256.Size)
	if size < n || size-n > limit {
		return nil, ErrCorrupt
	}
	limited := io.LimitReader(r, size)
	buf := make([]byte, n)
	if _, err := io.ReadFull(limited, buf); err != nil || decodeRecord(buf, header) != nil {
		return nil, ErrCorrupt
	}
	data := make([]byte, size-n)
	if _, err := io.ReadFull(limited, data); err != nil {
		return nil, ErrCorrupt
	}
	return data, nil
}

// ReplicaConfig accepts HTTPS, or plain HTTP on a literal loopback address.
// The token is an administrator credential for this receiver's namespace.
type ReplicaConfig struct {
	URL           string
	Token         string `json:"-"`
	RootCAs       *x509.CertPool
	MaxReplicaRTT time.Duration // zero selects the strict 2 ms admission ceiling
	Timeout       time.Duration // per RPC, zero selects ten seconds
}

type ReplicaClient struct {
	base, token string
	maxRTT      time.Duration
	client      *http.Client
}

func validReplicaToken(s string) bool {
	return len(s) >= 16 && len(s) <= 4096 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func NewReplicaClient(c ReplicaConfig) (*ReplicaClient, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) ||
		!validReplicaToken(c.Token) || c.MaxReplicaRTT < 0 || c.Timeout < 0 {
		return nil, fmt.Errorf("%w: expected a private WAL replica token and an HTTPS or loopback URL", ErrRange)
	}
	if c.MaxReplicaRTT == 0 {
		c.MaxReplicaRTT = DefaultMaxReplicaRTT
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	transport := &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs},
		DisableCompression: true, IdleConnTimeout: 90 * time.Second, MaxResponseHeaderBytes: 8192,
	}
	return &ReplicaClient{base: u.Scheme + "://" + u.Host + replicaPath, token: c.Token, maxRTT: c.MaxReplicaRTT,
		client: &http.Client{Transport: transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *ReplicaClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

func (c *ReplicaClient) call(ctx context.Context, q replicaRequest, body []byte) (replicaReply, []byte, error) {
	var reply replicaReply
	if err := checkGuard(ctx); err != nil {
		return reply, nil, err
	}
	if c == nil || c.client == nil || q.Op == 0 || int(q.Op) >= len(replicaOps) || len(body) > replicaMaxBody {
		return reply, nil, ErrReplica
	}
	q.Magic = [8]byte([]byte(replicaMagic))
	rand.Read(q.Nonce[:])
	q.Payload = sha256.Sum256(body)
	header := checkedRecord(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+replicaOps[q.Op], io.MultiReader(bytes.NewReader(header), bytes.NewReader(body)))
	if err != nil {
		return reply, nil, ErrRange
	}
	req.ContentLength = int64(len(header) + len(body))
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.client.Do(req)
	if err != nil {
		if e := checkGuard(ctx); e != nil {
			return reply, nil, e
		}
		return reply, nil, fmt.Errorf("%w: %s transport: %w", ErrReplica, replicaOps[q.Op], err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return reply, nil, ErrFenced
	case http.StatusUnprocessableEntity:
		return reply, nil, ErrCorrupt
	default:
		return reply, nil, fmt.Errorf("%w: %s status %d", ErrReplica, replicaOps[q.Op], resp.StatusCode)
	}
	var limit int64
	if q.Op == opRead {
		limit = replicaBatch
	}
	data, err := readReplicaMessage(resp.Body, resp.ContentLength, &reply, limit)
	if err != nil || resp.Header.Get("Content-Encoding") != "" || reply.Request != sha256.Sum256(header) ||
		reply.Store == (Digest{}) || (q.Op != opProbe && reply.Store != q.Store) || reply.Payload != sha256.Sum256(data) ||
		!reply.Tip.valid() || reply.Bytes < 0 {
		return reply, nil, ErrCorrupt
	}
	return reply, data, checkGuard(ctx)
}

// Probe warms the authenticated connection, then measures three actual
// round trips. Every sample must reach the same store, including warmup.
func (c *ReplicaClient) Probe(ctx context.Context) (Digest, error) {
	var id Digest
	var samples [3]time.Duration
	if c == nil || c.client == nil {
		return id, fmt.Errorf("%w: replicated_wal requires a configured WAL replica", ErrReplica)
	}
	for i := -1; i < len(samples); i++ {
		start := time.Now()
		r, _, err := c.call(ctx, replicaRequest{Op: opProbe}, nil)
		if err != nil {
			return Digest{}, err
		}
		if i >= 0 {
			samples[i] = time.Since(start)
			if r.Store != id {
				return Digest{}, ErrCorrupt
			}
		}
		id = r.Store
	}
	slices.Sort(samples[:])
	if samples[1] >= c.maxRTT {
		return Digest{}, fmt.Errorf("%w: WAL replica RTT %s must be below %s", ErrReplica, samples[1], c.maxRTT)
	}
	return id, nil
}

func (s *ReplicaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	auth := r.Header.Values("Authorization")
	if (r.TLS == nil && !net.ParseIP(host).IsLoopback()) || len(auth) != 1 ||
		subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+s.token)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var q replicaRequest
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, replicaPath) || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" || r.ContentLength < 0 ||
		r.ContentLength > int64(binary.Size(q)+sha256.Size+replicaMaxBody) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-r.Context().Done():
		return
	}
	var limit int64
	if r.URL.Path == replicaPath+"append" {
		limit = replicaMaxBody
	}
	data, err := readReplicaMessage(r.Body, r.ContentLength, &q, limit)
	if err != nil || string(q.Magic[:]) != replicaMagic || q.Op == 0 || int(q.Op) >= len(replicaOps) ||
		r.URL.Path != replicaPath+replicaOps[q.Op] || q.Payload != sha256.Sum256(data) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply, out, err := s.handle(r.Context(), q, data)
	if err != nil {
		switch {
		case errors.Is(err, ErrFenced), errors.Is(err, ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrCorrupt):
			w.WriteHeader(http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	reply.Request = sha256.Sum256(checkedRecord(q))
	reply.Store = s.id
	reply.Payload = sha256.Sum256(out)
	header := checkedRecord(reply)
	w.Header().Set("Content-Length", strconv.Itoa(len(header)+len(out)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	if _, err = w.Write(header); err == nil && len(out) > 0 {
		_, _ = w.Write(out)
	}
}
