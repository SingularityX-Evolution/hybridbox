package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// EdgeRelay is a DERP backend for an explicitly configured TLS-terminating edge.
// Its HTTP listener stays loopback; the edge publishes only /derp. Admission
// calls the pinned controller and fails closed. It never uses InsecureForTests.
type EdgeRelay struct {
	Region         *tailcfg.DERPRegion
	http, verifier *http.Server
	derp           *derpserver.Server
	control        *client.Client
	cancel         context.CancelFunc
	once           sync.Once
	done           chan struct{}
	mu             sync.Mutex
	err            error
}

type EdgeRelayOptions struct {
	STUNAddr              string
	DisableSTUN           bool
	PublicSTUNHost        string
	PublicSTUNPort        int
	STUNMaxPPS            int
	STUNBurst             int
	RelayReportURL        string
	RelayReportSecretFile string
	RelayUsageSink        func(context.Context, protocol.RelayUsageReport) error
}

func NewEdgeRelay(parent context.Context, address, hostname string, port int, keyFile string, cfg client.Config) (*EdgeRelay, error) {
	return NewEdgeRelayWithOptions(parent, address, hostname, port, keyFile, cfg, EdgeRelayOptions{})
}

// Edge STUN remains disabled until the protected listener is available.
func NewEdgeRelayWithOptions(parent context.Context, address, hostname string, port int, keyFile string, cfg client.Config, opts EdgeRelayOptions) (*EdgeRelay, error) {
	if _, err := loopbackAddress(address); err != nil {
		return nil, err
	}
	if hostname == "" || net.ParseIP(hostname) != nil || strings.ContainsAny(hostname, " /:\\?*\n\r") || port < 1 || port > 65535 || keyFile == "" {
		return nil, errors.New("explicit public TLS hostname, port and private relay key file required")
	}
	cc, err := client.New(cfg)
	if err != nil {
		return nil, err
	}
	private, err := edgeRelayKey(keyFile)
	if err != nil {
		cc.Close()
		return nil, err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		cc.Close()
		return nil, err
	}
	verify, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		listener.Close()
		cc.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	r := &EdgeRelay{control: cc, cancel: cancel, done: make(chan struct{})}
	r.derp = derpserver.New(private, func(string, ...any) {})
	r.verifier = &http.Server{Handler: http.HandlerFunc(r.verify), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	r.derp.SetVerifyClientURL("http://" + verify.Addr().String() + "/verify")
	r.derp.SetVerifyClientURLFailOpen(false)
	handler := derpserver.AddWebSocketSupport(r.derp, derpserver.Handler(r.derp))
	r.http = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != net.JoinHostPort(hostname, strconv.Itoa(port)) && !(port == 443 && req.Host == hostname) {
			http.Error(w, "invalid host", 400)
			return
		}
		if req.URL.Path != "/derp" || req.URL.RawQuery != "" {
			http.NotFound(w, req)
			return
		}
		handler.ServeHTTP(w, req)
	})}
	r.Region = &tailcfg.DERPRegion{RegionID: 901, RegionCode: "sbx-edge", RegionName: "hybridbox authenticated relay", Nodes: []*tailcfg.DERPNode{{Name: "sbx-edge", RegionID: 901, HostName: hostname, DERPPort: port, STUNPort: -1}}}
	for _, entry := range []struct {
		s *http.Server
		l net.Listener
	}{{r.http, listener}, {r.verifier, verify}} {
		go func(server *http.Server, ln net.Listener) {
			if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				r.mu.Lock()
				r.err = err
				r.mu.Unlock()
			}
			r.Close()
		}(entry.s, entry.l)
	}
	go func() { <-ctx.Done(); r.Close() }()
	return r, nil
}

func edgeRelayKey(path string) (key.NodePrivate, error) {
	var out key.NodePrivate
	raw, err := client.ReadPrivateFile(path, 1024)
	if errors.Is(err, os.ErrNotExist) {
		if err = client.EnsurePrivateDir(filepath.Dir(path)); err != nil {
			return out, err
		}
		out = key.NewNode()
		raw, _ := out.MarshalText()
		return out, client.CreatePrivateFile(path, raw)
	}
	if err != nil {
		return out, errors.New("relay key must be a private regular file")
	}
	if err = out.UnmarshalText(raw); err != nil || out.IsZero() {
		return out, errors.New("invalid relay key")
	}
	return out, nil
}

func (r *EdgeRelay) verify(w http.ResponseWriter, req *http.Request) {
	if req.Method != "POST" || req.URL.Path != "/verify" {
		http.NotFound(w, req)
		return
	}
	var body tailcfg.DERPAdmitClientRequest
	d := json.NewDecoder(http.MaxBytesReader(w, req.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || body.NodePublic.IsZero() {
		http.Error(w, "invalid admission request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	defer cancel()
	var result struct {
		Allow bool `json:"allow"`
	}
	if err := r.control.Do(ctx, "POST", "/v1/relay-admission", map[string]string{"node_public": body.NodePublic.String()}, &result, ""); err != nil {
		http.Error(w, "admission unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tailcfg.DERPAdmitClientResponse{Allow: result.Allow})
}
func (r *EdgeRelay) Close() error {
	r.once.Do(func() {
		r.cancel()
		r.http.Close()
		r.verifier.Close()
		r.derp.Close()
		r.control.Close()
		close(r.done)
	})
	return nil
}
func (r *EdgeRelay) Done() <-chan struct{} { return r.done }
func (r *EdgeRelay) Err() error            { r.mu.Lock(); defer r.mu.Unlock(); return r.err }
