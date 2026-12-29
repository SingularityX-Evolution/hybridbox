package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ForwardConfig must be populated from the node administrator's endpoint
// allowlist, not a sandbox request. Each URL grants exactly one host and port.
// The remote URL is kept intact in JuiceFS, preserving TLS verification and SNI.
type ForwardConfig struct {
	ID, StateDir string
	Guest        protocol.GuestEndpoint
	Endpoints    []string
	// Only local integration fixtures may approve loopback origin services.
	AllowLoopbackForTests bool
}

type ForwardSet struct {
	Mappings  []guest.EndpointMapping
	cancel    context.CancelFunc
	closers   []guest.ReverseTunnel
	listeners []net.Listener
	paths     []string
	done      chan struct{}
	once      sync.Once
}

type endpoint struct {
	host string
	port int
}

func parseEndpoint(raw string) (endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !guest.ValidEndpointHostname(u.Hostname()) {
		return endpoint{}, errors.New("approved storage endpoint must have an explicit DNS hostname and no credentials")
	}
	defaultPort := map[string]int{"ssh": 22, "http": 80, "https": 443, "redis": 6379, "rediss": 6379, "postgres": 5432, "postgresql": 5432}
	port, ok := defaultPort[u.Scheme]
	if !ok {
		return endpoint{}, errors.New("unsupported approved storage endpoint scheme")
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return endpoint{}, errors.New("invalid storage endpoint port")
		}
	}
	return endpoint{host: u.Hostname(), port: port}, nil
}

// StartForwardSet resolves each administrator-approved endpoint once and pins
// its IPs for the lifetime of this set. Clients send raw bytes, never a target
// selector. Redirects to unapproved hosts remain blocked by the VM network.
// Close before deleting the VM, and rebuild after every guest boot.
func StartForwardSet(parent context.Context, cfg ForwardConfig) (*ForwardSet, error) {
	if !protocol.ValidID(cfg.ID) || cfg.StateDir == "" || len(cfg.Endpoints) == 0 || len(cfg.Endpoints) > 32 {
		return nil, errors.New("storage forwarding configuration incomplete")
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.StateDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("storage forwarding directory must be private")
	}
	ctx, cancel := context.WithCancel(parent)
	f := &ForwardSet{cancel: cancel, done: make(chan struct{})}
	success := false
	defer func() {
		if !success {
			_ = f.Close()
		}
	}()
	seen := map[string]bool{}
	ipOwners := map[string]string{}
	for _, raw := range cfg.Endpoints {
		ep, err := parseEndpoint(raw)
		if err != nil {
			return nil, err
		}
		target := net.JoinHostPort(ep.host, strconv.Itoa(ep.port))
		if seen[target] {
			return nil, errors.New("duplicate approved storage endpoint")
		}
		seen[target] = true
		resolveCtx, resolveCancel := context.WithTimeout(ctx, 10*time.Second)
		ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, ep.host)
		resolveCancel()
		if err != nil || len(ips) == 0 {
			return nil, errors.New("approved storage endpoint cannot be resolved")
		}
		var addresses []string
		for _, ip := range ips {
			if ip.IP.IsUnspecified() || ip.IP.IsMulticast() || ip.IP.IsLinkLocalUnicast() || ip.IP.IsLinkLocalMulticast() || (ip.IP.IsLoopback() && !cfg.AllowLoopbackForTests) {
				return nil, errors.New("storage endpoint resolves to a prohibited address")
			}
			addresses = append(addresses, net.JoinHostPort(ip.IP.String(), strconv.Itoa(ep.port)))
		}
		hash := sha256.Sum256([]byte(cfg.ID + ":" + ep.host))
		loopback := fmt.Sprintf("127.80.%d.%d", hash[0], hash[1])
		if owner, ok := ipOwners[loopback]; ok && owner != ep.host {
			return nil, errors.New("storage endpoint loopback collision")
		}
		ipOwners[loopback] = ep.host
		// A fresh name prevents an interrupted previous agent from blocking
		// recovery or causing adoption of an unrelated listener. StateDir is
		// private; only this instance removes the paths it just created.
		reservation, err := os.CreateTemp(cfg.StateDir, "e-*.sock")
		if err != nil {
			return nil, err
		}
		path := reservation.Name()
		if err = reservation.Close(); err != nil {
			return nil, err
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
		ln, err := net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		f.listeners = append(f.listeners, ln)
		f.paths = append(f.paths, path)
		if err = os.Chmod(path, 0600); err != nil {
			return nil, err
		}
		tunnel, err := guest.NewSSH(cfg.Guest).ReverseForwardDynamic(ctx, path)
		if err != nil {
			return nil, err
		}
		f.closers = append(f.closers, tunnel)
		_, portText, err := net.SplitHostPort(tunnel.Addr().String())
		if err != nil {
			return nil, errors.New("SSH reverse listener returned an invalid address")
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1024 {
			return nil, errors.New("SSH reverse listener returned an invalid port")
		}
		f.Mappings = append(f.Mappings, guest.EndpointMapping{Hostname: ep.host, LoopbackIP: loopback, Port: ep.port, ReversePort: port})
		go func() {
			select {
			case <-tunnel.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		go fixedEndpointListener(ctx, ln, addresses)
	}
	if err = guest.ValidateEndpointMappings(f.Mappings); err != nil {
		return nil, err
	}
	success = true
	go func() { <-ctx.Done(); _ = f.Close() }()
	return f, nil
}

func (f *ForwardSet) Done() <-chan struct{} { return f.done }
func (f *ForwardSet) Close() error {
	f.once.Do(func() {
		f.cancel()
		for _, t := range f.closers {
			_ = t.Close()
		}
		for _, l := range f.listeners {
			_ = l.Close()
		}
		for _, path := range f.paths {
			_ = os.Remove(path)
		}
		close(f.done)
	})
	return nil
}

func fixedEndpointListener(ctx context.Context, ln net.Listener, addresses []string) {
	defer ln.Close()
	for {
		a, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer a.Close()
			var b net.Conn
			for _, address := range addresses {
				var dialErr error
				b, dialErr = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
				if dialErr == nil {
					break
				}
			}
			if b == nil {
				return
			}
			defer b.Close()
			bridgeEndpoint(ctx, a, b)
		}()
	}
}

func bridgeEndpoint(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
			return
		case <-done:
		}
	}
}

// RequireMetadataEndpoint prevents a strict mount from being declared prepared
// when its network metadata URL was omitted from the approved list.
func RequireMetadataEndpoint(metaURL string, mappings []guest.EndpointMapping) error {
	if strings.HasPrefix(metaURL, "sqlite3://") {
		return nil
	}
	u, err := url.Parse(metaURL)
	if err != nil {
		return errors.New("invalid metadata endpoint")
	}
	u.User = nil // username is safe in profile metadata, not in endpoint allowlists.
	ep, err := parseEndpoint(u.String())
	if err != nil {
		return err
	}
	for _, m := range mappings {
		if m.Hostname == ep.host && m.Port == ep.port {
			return nil
		}
	}
	return errors.New("metadata endpoint is not approved for strict storage forwarding")
}

// requireTypedEndpoints compares only in-memory authorities. A DSN parse error
// may include the whole secret, so no parser error crosses this boundary.
func requireTypedEndpoints(p protocol.StorageProfile, documents map[string]map[string]string, mappings []guest.EndpointMapping) error {
	denied := &protocol.StorageDiagnostic{Code: protocol.StorageNetworkUnapproved, Message: "configure approved storage forwards for every remote host and port"}
	covered := func(host string, port int) bool {
		for _, m := range mappings {
			if strings.EqualFold(m.Hostname, host) && m.Port == port {
				return true
			}
		}
		return false
	}
	var ref, origin, bucket string
	switch p.Driver {
	case protocol.StorageDriverSSHFS:
		port := p.SSHFS.Port
		if port == 0 {
			port = 22
		}
		if !covered(p.SSHFS.Host, port) {
			return denied
		}
		return nil
	case protocol.StorageDriverLayerFS:
		ref, origin, bucket = p.LayerFS.StoreDSNSecretRef, p.LayerFS.Endpoint, p.LayerFS.Bucket
	case protocol.StorageDriverJuiceFS:
		ref, origin, bucket = p.JuiceFS.MetaURLSecretRef, p.JuiceFS.Endpoint, p.JuiceFS.Bucket
		if origin == "" && p.JuiceFS.StorageType != "" && p.JuiceFS.StorageType != "file" {
			return denied
		}
	case protocol.StorageDriverOSSFS:
		origin = p.OSSFS.Endpoint
	default:
		return denied
	}
	if ref != "" {
		u, err := url.Parse(documents[ref]["VALUE"])
		if err != nil || u.Opaque != "" || u.Fragment != "" {
			return denied
		}
		// Do not accept DSN parameters that can select a different server.
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return denied
		}
		for key := range q {
			switch strings.ToLower(key) {
			case "sslmode", "connect_timeout", "application_name", "timeout":
			default:
				return denied
			}
		}
		if u.Scheme == "sqlite3" && p.Driver == protocol.StorageDriverJuiceFS {
			if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
				return denied
			}
		} else {
			switch u.Scheme {
			case "postgres", "postgresql":
			case "redis", "rediss":
				if p.Driver != protocol.StorageDriverJuiceFS {
					return denied
				}
			default:
				return denied
			}
			u.User = nil
			u.RawQuery = ""
			ep, err := parseEndpoint(u.String())
			if err != nil || !covered(ep.host, ep.port) {
				return denied
			}
		}
	}
	if origin != "" {
		ep, err := parseEndpoint(origin)
		if err != nil || !covered(ep.host, ep.port) {
			return denied
		}
	} else if bucket != "" {
		return denied
	}
	return nil
}
