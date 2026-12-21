package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)) }
func writePrivate(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		_ = f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		_ = f.Close()
		return e
	}
	return f.Close()
}
func (s *Server) loadKeys() error {
	dir := s.cfg.StateDir
	freshCA := false
	caFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	caPEM, e := os.ReadFile(caFile)
	if os.IsNotExist(e) {
		if _, x := os.Stat(keyFile); x == nil {
			return fmt.Errorf("incomplete CA state: preserve keys and restore backup")
		}
		_, key, x := ed25519.GenerateKey(rand.Reader)
		if x != nil {
			return x
		}
		n, x := serial()
		if x != nil {
			return x
		}
		now := s.now()
		c := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "hybridbox device CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, x := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
		if x != nil {
			return x
		}
		kb, x := x509.MarshalPKCS8PrivateKey(key)
		if x != nil {
			return x
		}
		if x = writePrivate(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})); x != nil {
			return x
		}
		caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if x = writePrivate(caFile, caPEM); x != nil {
			return x
		}
		freshCA = true
	} else if e != nil {
		return e
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return fmt.Errorf("invalid CA PEM")
	}
	s.ca, e = x509.ParseCertificate(block.Bytes)
	if e != nil {
		return e
	}
	if !s.ca.IsCA || !s.now().Before(s.ca.NotAfter) {
		return fmt.Errorf("invalid or expired CA")
	}
	kb, e := os.ReadFile(keyFile)
	if e != nil {
		return e
	}
	block, _ = pem.Decode(kb)
	if block == nil {
		return fmt.Errorf("invalid CA key")
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return e
	}
	var ok bool
	s.caKey, ok = key.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("unsupported CA key")
	}
	if !s.caKey.Public().(ed25519.PublicKey).Equal(s.ca.PublicKey) {
		return fmt.Errorf("CA key mismatch")
	}
	s.caPEM = caPEM
	grantPath := filepath.Join(dir, "grant-key.pem")
	gb, e := os.ReadFile(grantPath)
	if os.IsNotExist(e) {
		if !freshCA {
			return fmt.Errorf("grant signing key missing from existing state; restore backup")
		}
		_, k, x := ed25519.GenerateKey(rand.Reader)
		if x != nil {
			return x
		}
		b, x := x509.MarshalPKCS8PrivateKey(k)
		if x != nil {
			return x
		}
		gb = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
		if x = writePrivate(grantPath, gb); x != nil {
			return x
		}
	} else if e != nil {
		return e
	}
	block, _ = pem.Decode(gb)
	if block == nil {
		return fmt.Errorf("invalid grant key")
	}
	key, e = x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return e
	}
	s.grantKey, ok = key.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("invalid grant key type")
	}
	certFile, serverKeyFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")
	if _, e = os.Stat(certFile); os.IsNotExist(e) {
		if !freshCA {
			return fmt.Errorf("server certificate missing from existing state; restore backup")
		}
		if _, x := os.Stat(serverKeyFile); x == nil {
			return fmt.Errorf("incomplete server certificate state")
		}
		_, k, x := ed25519.GenerateKey(rand.Reader)
		if x != nil {
			return x
		}
		n, x := serial()
		if x != nil {
			return x
		}
		now := s.now()
		c := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		for _, name := range s.cfg.ServerNames {
			if ip := net.ParseIP(name); ip != nil {
				c.IPAddresses = append(c.IPAddresses, ip)
			} else if name != "" && !strings.ContainsAny(name, " /:*?\\\n\r") {
				c.DNSNames = append(c.DNSNames, name)
			} else {
				return fmt.Errorf("invalid TLS server name")
			}
		}
		b, x := x509.CreateCertificate(rand.Reader, c, s.ca, k.Public(), s.caKey)
		if x != nil {
			return x
		}
		keyDER, x := x509.MarshalPKCS8PrivateKey(k)
		if x != nil {
			return x
		}
		if x = writePrivate(serverKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); x != nil {
			return x
		}
		if x = writePrivate(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})); x != nil {
			return x
		}
	} else if e != nil {
		return e
	}
	return nil
}
func (s *Server) TLSFiles() (cert, key, ca string, err error) {
	return filepath.Join(s.cfg.StateDir, "server.pem"), filepath.Join(s.cfg.StateDir, "server-key.pem"), filepath.Join(s.cfg.StateDir, "ca.pem"), nil
}
func (s *Server) TLSConfig() (*tls.Config, error) {
	c, k, _, _ := s.TLSFiles()
	cert, e := tls.LoadX509KeyPair(c, k)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return nil, e
	}
	if !s.now().Before(leaf.NotAfter) {
		return nil, fmt.Errorf("server certificate expired")
	}
	for _, name := range s.cfg.ServerNames {
		if e = leaf.VerifyHostname(name); e != nil {
			return nil, fmt.Errorf("existing server certificate does not cover configured name; supply matching identity state")
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.ca)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}, nil
}
func (s *Server) issueDevice(csrPEM, nodeID string) (string, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return "", fmt.Errorf("invalid certificate request")
	}
	csr, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil {
		return "", e
	}
	if e = csr.CheckSignature(); e != nil {
		return "", e
	}
	if _, ok := csr.PublicKey.(ed25519.PublicKey); !ok {
		return "", fmt.Errorf("device key must be Ed25519")
	}
	n, e := serial()
	if e != nil {
		return "", e
	}
	now := s.now()
	c := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: nodeID}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 3, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	b, e := x509.CreateCertificate(rand.Reader, c, s.ca, csr.PublicKey, s.caKey)
	if e != nil {
		return "", e
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})), nil
}
