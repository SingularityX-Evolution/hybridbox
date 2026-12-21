package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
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
	stun           *edgeSTUNServer
	usageHook      *relayBytesHook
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

func validPublicSTUNHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsValid() && ip.Zone() == "" {
		return true
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			isDigit := ch >= '0' && ch <= '9'
			isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
			if !isDigit && !isAlpha && ch != '-' {
				return false
			}
			if !isDigit {
				allNumeric = false
			}
		}
	}
	return !allNumeric
}

// NewEdgeRelayWithOptions starts an authenticated edge DERP backend with
// optional rate-limited, anti-amplification UDP STUN and read-only byte
// accounting hooks. STUN stays disabled unless STUNAddr is explicitly set and
// DisableSTUN is false.
func NewEdgeRelayWithOptions(parent context.Context, address, hostname string, port int, keyFile string, cfg client.Config, opts EdgeRelayOptions) (*EdgeRelay, error) {
	if _, err := loopbackAddress(address); err != nil {
		return nil, err
	}
	if hostname == "" || net.ParseIP(hostname) != nil || strings.ContainsAny(hostname, " /:\\?*\n\r") || port < 1 || port > 65535 || keyFile == "" {
		return nil, errors.New("explicit public TLS hostname, port and private relay key file required")
	}
	if opts.PublicSTUNHost != "" && !validPublicSTUNHost(opts.PublicSTUNHost) {
		return nil, errors.New("invalid public STUN host")
	}
	stunCfg, err := normalizeEdgeSTUNConfig(opts)
	if err != nil {
		return nil, err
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
		_ = listener.Close()
		cc.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	r := &EdgeRelay{control: cc, cancel: cancel, done: make(chan struct{})}

	// Bind UDP STUN before starting any goroutines so constructor failures
	// synchronously release every resource without racing Close().
	stunEnabled := opts.STUNAddr != "" && !opts.DisableSTUN
	if stunEnabled {
		stunSrv, err := newEdgeSTUN(ctx, opts.STUNAddr, stunCfg)
		if err != nil {
			cancel()
			_ = verify.Close()
			_ = listener.Close()
			cc.Close()
			return nil, err
		}
		r.stun = stunSrv
	}

	r.derp = derpserver.New(private, func(string, ...any) {})
	r.verifier = &http.Server{Handler: http.HandlerFunc(r.verify), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	r.derp.SetVerifyClientURL("http://" + verify.Addr().String() + "/verify")
	r.derp.SetVerifyClientURLFailOpen(false)

	var handler http.Handler
	if opts.RelayUsageSink != nil {
		r.usageHook = newRelayBytesHook(ctx, "sbx-edge:"+hostname, defaultRelayUsageWindow, opts.RelayUsageSink)
		handler = r.usageHook.derpHandler(r.derp)
	} else {
		handler = derpserver.AddWebSocketSupport(r.derp, derpserver.Handler(r.derp))
	}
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

	primaryNode := &tailcfg.DERPNode{
		Name:             "sbx-edge",
		RegionID:         901,
		HostName:         hostname,
		DERPPort:         port,
		STUNPort:         -1,
		InsecureForTests: false,
	}
	nodes := []*tailcfg.DERPNode{primaryNode}
	if r.stun != nil {
		publishedPort := r.stun.Port()
		if opts.PublicSTUNPort > 0 {
			publishedPort = opts.PublicSTUNPort
		}
		if opts.PublicSTUNHost == "" || opts.PublicSTUNHost == hostname {
			primaryNode.STUNPort = publishedPort
		} else {
			stunNode := &tailcfg.DERPNode{
				Name:             "sbx-edge-stun",
				RegionID:         901,
				HostName:         opts.PublicSTUNHost,
				STUNPort:         publishedPort,
				STUNOnly:         true,
				InsecureForTests: false,
			}
			if ip, err := netip.ParseAddr(opts.PublicSTUNHost); err == nil && ip.IsValid() {
				if ip.Is4() {
					stunNode.IPv4 = ip.String()
					stunNode.IPv6 = "none"
				} else {
					stunNode.IPv4 = "none"
					stunNode.IPv6 = ip.String()
				}
			}
			nodes = append(nodes, stunNode)
		}
	}
	r.Region = &tailcfg.DERPRegion{
		RegionID:   901,
		RegionCode: "sbx-edge",
		RegionName: "hybridbox authenticated relay",
		Nodes:      nodes,
	}

	// Start background goroutines only after every field of r is initialized.
	if r.usageHook != nil {
		r.usageHook.Start()
	}
	if r.stun != nil {
		r.stun.Start(func(err error) {
			r.setError(err)
			_ = r.Close()
		})
	}
	for _, entry := range []struct {
		s *http.Server
		l net.Listener
	}{{r.http, listener}, {r.verifier, verify}} {
		go func(server *http.Server, ln net.Listener) {
			if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				r.setError(err)
			}
			r.Close()
		}(entry.s, entry.l)
	}
	go func() { <-ctx.Done(); r.Close() }()
	return r, nil
}

// STUNStats returns a sanitized snapshot of edge STUN counters. When STUN is
// disabled, Enabled is false and ListenPort is -1.
func (r *EdgeRelay) STUNStats() STUNStats {
	if r.stun == nil {
		return STUNStats{Enabled: false, ListenPort: -1}
	}
	return r.stun.Stats()
}

// RelayUsageStats returns a sanitized snapshot of asynchronous relay usage
// delivery counters.
func (r *EdgeRelay) RelayUsageStats() RelayUsageHookStats {
	if r.usageHook == nil {
		return RelayUsageHookStats{}
	}
	return r.usageHook.Stats()
}

// STUNAddr returns the bound local UDP STUN address, or nil when STUN is disabled.
func (r *EdgeRelay) STUNAddr() net.Addr {
	if r.stun == nil {
		return nil
	}
	return r.stun.LocalAddr()
}

func (r *EdgeRelay) setError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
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
		if r.cancel != nil {
			r.cancel()
		}
		// Start the shared usage-drain deadline before derp.Close() tears down
		// active connections so all final flushes share one overall bound.
		if r.usageHook != nil {
			r.usageHook.BeginShutdown()
		}
		if r.stun != nil {
			_ = r.stun.Close()
		}
		if r.http != nil {
			_ = r.http.Close()
		}
		if r.verifier != nil {
			_ = r.verifier.Close()
		}
		if r.derp != nil {
			_ = r.derp.Close()
		}
		if r.usageHook != nil {
			r.usageHook.Close()
		}
		if r.control != nil {
			r.control.Close()
		}
		close(r.done)
	})
	return nil
}

func (r *EdgeRelay) Done() <-chan struct{} { return r.done }
func (r *EdgeRelay) Err() error            { r.mu.Lock(); defer r.mu.Unlock(); return r.err }
