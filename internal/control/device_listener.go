package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DeviceTLSConfig creates a second certificate, never replacing the original
// loopback identity. Both listeners use this supervisor and its one SQL writer.
func (s *Supervisor) DeviceTLSConfig(names []string) (*tls.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.current.(*Server)
	if !ok || !s.accepting || s.closed {
		return nil, errors.New("control generation unavailable")
	}
	return current.deviceTLSConfig(names)
}

func (s *Server) deviceTLSConfig(names []string) (*tls.Config, error) {
	if len(names) == 0 || len(names) > 16 {
		return nil, errors.New("device listener requires explicit TLS names")
	}
	for _, name := range names {
		if name == "" || len(name) > 253 || strings.ContainsAny(name, " /:*?\\\n\r") {
			if net.ParseIP(name) == nil {
				return nil, errors.New("invalid device listener TLS name")
			}
		}
	}
	path := filepath.Join(s.cfg.StateDir, "device-server.pem")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		pub, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		n, err := serial()
		if err != nil {
			return nil, err
		}
		leaf := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: names[0]}, NotBefore: s.now().Add(-time.Minute), NotAfter: s.now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		for _, name := range names {
			if ip := net.ParseIP(name); ip != nil {
				leaf.IPAddresses = append(leaf.IPAddresses, ip)
			} else {
				leaf.DNSNames = append(leaf.DNSNames, name)
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, s.ca, pub, s.caKey)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			return nil, err
		}
		raw = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
		if err = writePrivate(path, raw); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("device TLS identity must be a private regular file")
	}
	cert, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, errors.New("invalid device TLS identity")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.ca)
	for _, name := range names {
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: s.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return nil, errors.New("existing device listener certificate does not cover configured identity; preserve state")
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}, nil
}
