package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// LocalRelay is a real DERP/STUN relay restricted to loopback development.
// Its ephemeral TLS certificate is intentionally trusted only through the
// loopback region's InsecureForTests marker. Never publish this region remotely.
type LocalRelay struct {
	Region *tailcfg.DERPRegion
	server *derpserver.Server
	http   *http.Server
	cancel context.CancelFunc
	once   sync.Once
	mu     sync.Mutex
	err    error
	done   chan struct{}
}

func NewLocalRelay(parent context.Context, httpAddress, stunAddress string) (*LocalRelay, error) {
	ip, err := loopbackAddress(httpAddress)
	if err != nil {
		return nil, err
	}
	stunIP, err := loopbackAddress(stunAddress)
	if err != nil || !ip.Equal(stunIP) {
		return nil, errors.New("relay HTTP and STUN must use the same explicit loopback IP")
	}
	certificate, err := localCertificate(ip)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", httpAddress)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	stun := stunserver.New(ctx)
	if err = stun.Listen(stunAddress); err != nil {
		listener.Close()
		cancel()
		return nil, err
	}
	server := derpserver.New(key.NewNode(), func(string, ...any) {})
	r := &LocalRelay{server: server, cancel: cancel, done: make(chan struct{})}
	r.http = &http.Server{
		Handler:           derpserver.AddWebSocketSupport(server, derpserver.Handler(server)),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
	}
	node := &tailcfg.DERPNode{
		Name: "sbx-local", RegionID: 1, HostName: ip.String(),
		DERPPort:         listener.Addr().(*net.TCPAddr).Port,
		STUNPort:         stun.LocalAddr().(*net.UDPAddr).Port,
		InsecureForTests: true, STUNTestIP: ip.String(), IPv4: "none", IPv6: "none",
	}
	if ip.To4() != nil {
		node.IPv4 = ip.String()
	} else {
		node.IPv6 = ip.String()
	}
	r.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "sbx-local", RegionName: "Local development", Nodes: []*tailcfg.DERPNode{node}}
	go func() {
		if err := stun.Serve(); err != nil && ctx.Err() == nil {
			r.setError(err)
		}
		_ = r.Close()
	}()
	go func() {
		if err := r.http.Serve(tls.NewListener(listener, r.http.TLSConfig)); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			r.setError(err)
		}
		_ = r.Close()
	}()
	go func() {
		<-ctx.Done()
		_ = r.Close()
	}()
	return r, nil
}

func (r *LocalRelay) Done() <-chan struct{} { return r.done }
func (r *LocalRelay) Err() error            { r.mu.Lock(); defer r.mu.Unlock(); return r.err }
func (r *LocalRelay) setError(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = err
	}
}

func (r *LocalRelay) Close() error {
	r.once.Do(func() {
		r.cancel()
		_ = r.http.Close()
		_ = r.server.Close() // HTTP.Close alone cannot close hijacked DERP streams.
		close(r.done)
	})
	return nil
}

func loopbackAddress(address string) (net.IP, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("relay requires an explicit loopback IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("development relay cannot bind a non-loopback address")
	}
	return ip, nil
}

func localCertificate(ip net.IP) (tls.Certificate, error) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "sbx local relay"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, private)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
