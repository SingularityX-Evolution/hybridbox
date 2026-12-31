//go:build linux

package egress

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/net/dns/dnsmessage"
)

// The mock is connected solely by net.Pipe. No host resolver, TCP listener
// or external DNS server participates in this test.
type operatorPipe struct {
	listener, dns, target string
	cert                  tls.Certificate
	observed              chan string
}

func (p *operatorPipe) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != p.listener {
		return nil, errUnavailable
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		b.SetDeadline(time.Now().Add(5 * time.Second))
		r, e := http.ReadRequest(bufio.NewReader(b))
		if e != nil || r.Method != "CONNECT" {
			return
		}
		p.observed <- r.Host
		io.WriteString(b, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if r.Host == p.target {
			io.WriteString(b, "ok")
			return
		}
		if r.Host != p.dns {
			return
		}
		c := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{p.cert}, MinVersion: tls.VersionTLS12})
		req, e := http.ReadRequest(bufio.NewReader(c))
		if e != nil || req.URL.Path != "/dns-query" || req.Method != "POST" {
			return
		}
		raw, e := io.ReadAll(req.Body)
		var m dnsmessage.Message
		if e != nil || m.Unpack(raw) != nil || len(m.Questions) != 1 || m.Questions[0].Name.String() != "public.example." {
			return
		}
		m.Response = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}}}}
		raw, e = m.Pack()
		if e != nil {
			return
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", len(raw))
		c.Write(raw)
	}()
	return a, nil
}
func TestOperatorCONNECT(t *testing.T) {
	// Isolate the test CA from the process-wide system trust cache.
	if os.Getenv("HB_OPERATOR_TEST_CHILD") != "1" {
		c := exec.Command(os.Args[0], "-test.run=^TestOperatorCONNECT$")
		c.Env = append(os.Environ(), "HB_OPERATOR_TEST_CHILD=1")
		if err := c.Run(); err != nil {
			t.Fatal("isolated CONNECT test", err)
		}
		return
	}
	d, _, _ := localFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(d.local.anchor.DNS)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca)
	pipe := &operatorPipe{listener: d.local.address, dns: net.JoinHostPort(d.local.anchor.DNS, "443"), target: net.JoinHostPort(netip.AddrFrom4([4]byte{9, 9, 9, 9}).String(), "443"), cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, observed: make(chan string, 3)}
	p := protocol.LocalityProfile{ID: "example", Project: "stage", Version: 1, Country: "MY", EgressProfileID: "egp-approved", EgressNodeID: "relay", Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	n := protocol.NetworkPolicy{Locality: &p, EgressMode: protocol.EgressModeRelay, ProxyPublicWeb: true, EgressNodeID: p.EgressNodeID, EgressProfileID: p.EgressProfileID}
	s := Server{cfg: Config{localityVerified: true, Policy: &n, Upstream: d.local.upstream(), Dialer: pipe, ConnectTimeout: 4 * time.Second, Resolver: noLocalDNS{}}, localAddresses: interfaceAddresses, connections: map[*trackedConn]struct{}{}}
	conn, err := s.dial(t.Context(), "tcp", "public.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ok" || len(pipe.observed) != 2 || <-pipe.observed != pipe.dns || <-pipe.observed != pipe.target {
		t.Fatal("unexpected route")
	}
}
