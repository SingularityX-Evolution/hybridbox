// Package client provides the shared pinned-TLS control client used by CLI and nodes.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/diag"
	"github.com/SingularityX-Evolution/hybridbox/internal/hosthttp"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Config struct {
	OrgID        string `json:"org_id,omitempty"`
	SystemRoots  bool   `json:"system_roots,omitempty"`
	URL          string `json:"url"`
	CAFile       string `json:"ca_file"`
	Token        string `json:"token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	Project      string `json:"project,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	CertFile     string `json:"cert_file,omitempty"`
	KeyFile      string `json:"key_file,omitempty"`
}
type Client struct {
	cliVersion string
	// OnRegistration is installed only by the daemon before its first call.
	OnRegistration func(*url.URL, any, string)
	cfg            Config
	http           *http.Client
}

// ErrListenerPending is authoritative only for the connection-grant endpoint.
var ErrListenerPending = errors.New("execution not dispatched: node listener pending")

type Error struct {
	Status        int
	Code, Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("control request failed (%d %s): %s", e.Status, e.Code, e.Message)
}
func Load(path string) (Config, error) {
	var c Config
	b, e := ReadPrivateFile(path, maxConfigBytes)
	if errors.Is(e, ErrNotPrivateFile) || errors.Is(e, ErrPrivateFileTooLarge) {
		return c, errors.New("client configuration must be a private regular file " + privateFileHint)
	}
	if e != nil {
		return c, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, errors.New("invalid client configuration")
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		return c, errors.New("invalid trailing configuration data")
	}
	return c, nil
}
func Save(path string, c Config) error {
	// Validate the raw path before filepath.Dir/Abs/Clean can resolve
	// drive-relative or dot segments (Windows; a no-op on Unix).
	if e := checkRawPrivatePath(path); e != nil {
		return e
	}
	parent := filepath.Dir(path)
	// EnsurePrivateDir validates every existing ancestor before creating any
	// missing directory (top-down on Windows), so a rejected path has no side
	// effects; WritePrivateFile then re-pins and re-verifies the directory for
	// the whole write.
	if e := EnsurePrivateDir(parent); e != nil {
		return e
	}
	if st, e := os.Lstat(path); e == nil && !st.Mode().IsRegular() {
		return errors.New("refusing non-regular configuration path")
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return e
	}
	return WritePrivateFile(path, append(b, '\n'))
}
func New(c Config) (*Client, error) {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("control URL must be an HTTPS origin")
	}
	var pool *x509.CertPool
	if c.CAFile == "" {
		if !c.SystemRoots || c.KeyFile != "" || c.NodeID != "" {
			return nil, errors.New("pinned control CA file is required")
		}
	} else {
		raw, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, fmt.Errorf("read pinned CA: %w", e)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid pinned CA")
		}
	}
	tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return nil, errors.New("both device certificate and key are required")
	}
	if c.KeyFile != "" {
		cert, e := loadDeviceIdentity(c.CertFile, c.KeyFile)
		if errors.Is(e, ErrNotPrivateFile) || errors.Is(e, ErrPrivateFileTooLarge) {
			return nil, errors.New("device key must be a private regular file")
		}
		if errors.Is(e, fs.ErrNotExist) && !errors.Is(e, errDeviceCertificate) {
			return nil, e
		}
		if e != nil {
			return nil, errors.New("cannot load device identity")
		}
		tc.Certificates = []tls.Certificate{cert}
		// Reload only on a TLS handshake so atomic device certificate renewal is
		// picked up without replacing shared clients or interrupting active streams.
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			latest, err := loadDeviceIdentity(c.CertFile, c.KeyFile)
			if errors.Is(err, ErrNotPrivateFile) || errors.Is(err, ErrPrivateFileTooLarge) || (errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errDeviceCertificate)) {
				return nil, errors.New("invalid device identity key permissions")
			}
			return &latest, err
		}
	}
	c.URL = strings.TrimRight(c.URL, "/")
	tr := hosthttp.ControlTransport(tc)
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 5 * time.Second}
	var rt http.RoundTripper = tr
	if tc.GetClientCertificate != nil {
		device := new(deviceTransport)
		device.current.Store(tr)
		rt = device
	}
	return &Client{cfg: c, http: &http.Client{
		Timeout:       35 * time.Second,
		Transport:     rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}
func (c *Client) Close() { c.http.CloseIdleConnections() }

// The agent closes idle connections after atomically renewing its device
// certificate. An HTTP/2 connection with an active long poll is still eligible
// for new streams. Retire the whole pool so new calls use the renewed identity
// while existing streams finish normally.
type deviceTransport struct {
	current atomic.Pointer[http.Transport]
}

func (d *deviceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return d.current.Load().RoundTrip(r)
}

func (d *deviceTransport) CloseIdleConnections() {
	old := d.current.Load()
	if d.current.CompareAndSwap(old, old.Clone()) {
		old.CloseIdleConnections()
	}
}

// Transport may still be reading the request when Do returns an error.
// Only wipe the encoded profile after the transport relinquishes the body.
type privateRequest struct {
	mu             sync.Mutex
	remaining, raw []byte
}

func (b *privateRequest) Read(dst []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.remaining) == 0 {
		return 0, io.EOF
	}
	n := copy(dst, b.remaining)
	b.remaining = b.remaining[n:]
	return n, nil
}
func (b *privateRequest) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.raw)
	b.remaining = nil
	return nil
}

func (c *Client) Do(ctx context.Context, method, path string, body, out any, idem string) error {
	if !strings.HasPrefix(path, "/v1/") && !strings.HasPrefix(path, "/healthz") {
		return errors.New("unsupported control path")
	}
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		if path == "/v1/egress/profiles" || strings.HasPrefix(path, "/v1/storage-") {
			private := &privateRequest{raw: b, remaining: b}
			defer private.Close()
			reader = private
		} else {
			reader = bytes.NewReader(b)
		}
	}
	r, e := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, reader)
	if e != nil {
		return e
	}
	if q, ok := body.(protocol.VolumeLeaseRequest); ok {
		if q.RecoveryVersion == 1 {
			r.Header.Set(protocol.VolumeRecoveryHeader, "1")
		}
		if q.ReplicaVersion == 1 {
			r.Header.Set(protocol.VolumeReplicaHeader, "1")
		}
	}
	if c.cliVersion != "" {
		r.Header.Set("X-HBX-Client-Role", "cli")
		r.Header.Set("X-HBX-Client-Version", c.cliVersion)
		r.Header.Set("X-HBX-Client-Protocol", protocol.Version)
	}
	if c.cfg.Project != "" && c.cfg.KeyFile == "" {
		r.Header.Set("X-HBX-Project", c.cfg.Project)
	}
	if c.cfg.Token != "" {
		r.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		r.Header.Set("Idempotency-Key", idem)
	}
	if diag.Enabled() {
		r = r.WithContext(diag.Trace(ctx))
	}
	// Registration writes are never replayable, including HTTP/2 retries.
	if method == "POST" && r.URL.Path == "/v1/egress/nodes" {
		r.GetBody = nil
	}
	resp, e := c.http.Do(r)
	if e != nil {
		return fmt.Errorf("control transport failed: %w", e)
	}
	defer resp.Body.Close()
	diag.Record(ctx, "http_version", time.Time{}, nil, int64(resp.ProtoMajor))
	diag.Record(ctx, "http_status", time.Time{}, nil, int64(resp.StatusCode/100))
	raw, e := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	diag.Record(ctx, "http_read", time.Time{}, e, int64(len(raw)))
	if e != nil {
		// A partial error response cannot hide a hard HTTP rejection.
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return &Error{resp.StatusCode, "invalid_response", "incomplete control response"}
		}
		return e
	}
	defer clear(raw)
	if len(raw) > 4<<20 {
		return errors.New("control response exceeds size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var api struct {
			protocol.APIError
			Dispatched *bool `json:"dispatched"`
		}
		if json.Unmarshal(raw, &api) != nil {
			api.Code = "invalid_response"
			api.Message = "control returned an unexpected response"
		}
		if req, ok := body.(protocol.ConnectionRequest); ok && req.Action == "exec" && method == "POST" && path == "/v1/connections" && resp.StatusCode == http.StatusConflict && api.Code == "transient_not_ready" && api.Dispatched != nil && !*api.Dispatched {
			return ErrListenerPending
		}
		if resp.StatusCode == http.StatusConflict && api.Code == "rollback_blocked" && strings.HasPrefix(path, "/v1/nodes/self/ephemeral-rollback/") {
			var report protocol.RollbackReport
			if json.Unmarshal(raw, &report) == nil && len(report.Blockers) > 0 {
				return report.Err()
			}
		}
		return &Error{resp.StatusCode, api.Code, api.Message}
	}
	if out != nil && len(raw) > 0 {
		if e = json.Unmarshal(raw, out); e != nil {
			return errors.New("invalid control JSON response")
		}
	}
	if method == "POST" && r.URL.Path == "/v1/egress/nodes" {
		epoch := resp.Header.Get("X-HBX-Egress-Epoch")
		notify := func() {
			if c.OnRegistration != nil {
				c.OnRegistration(r.URL, body, epoch)
			}
		}
		// Only a validated, timely heartbeat can publish a daemon version.
		if receipt, ok := out.(interface{ RegistrationReceipt(string, func()) }); ok {
			receipt.RegistrationReceipt(epoch, notify)
		} else {
			notify()
		}
	}
	return nil
}

// maxConfigBytes bounds the private client configuration file.
const maxConfigBytes = 256 << 10

// maxDeviceKeyBytes bounds a PEM device private key.
const maxDeviceKeyBytes = 1 << 20

// errDeviceCertificate marks failures reading the (public) certificate file,
// so they are not confused with key privacy or key absence.
var errDeviceCertificate = errors.New("device certificate unavailable")

// loadDeviceIdentity reads the device key through ReadPrivateFile, so the
// privacy proof and the read share one handle on Windows, then pairs it with
// the device certificate.
func loadDeviceIdentity(certFile, keyFile string) (tls.Certificate, error) {
	keyPEM, err := ReadPrivateFile(keyFile, maxDeviceKeyBytes)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: %w", errDeviceCertificate, err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// DoVolumeObject keeps binary transfers on the pinned device transport.
// Only an origin-relative volume endpoint can use this client identity.
func (c *Client) DoVolumeObject(req *http.Request) (*http.Response, error) {
	if c.cfg.NodeID == "" || c.cfg.KeyFile == "" || req.URL.IsAbs() || req.URL.Host != "" || req.URL.RawQuery != "" || req.URL.RawPath != "" ||
		!strings.HasPrefix(req.URL.Path, "/v1/nodes/self/volumes/") || strings.Contains(req.URL.Path, "..") {
		return nil, errors.New("invalid volume object request")
	}
	r := req.Clone(req.Context())
	u, err := url.Parse(c.cfg.URL + req.URL.Path)
	if err != nil {
		return nil, err
	}
	r.URL = u
	r.Host = u.Host
	return c.http.Do(r)
}
