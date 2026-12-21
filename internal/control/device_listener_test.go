package control

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDeviceListenerRetainsExistingNodeAndServerIdentities(t *testing.T) {
	f := newFixture(t, "operator")
	node, device, _ := f.enroll(f.enrollment(60))
	before := map[string][]byte{}
	for _, name := range []string{"ca.pem", "ca-key.pem", "server.pem", "server-key.pem", "grant-key.pem"} {
		before[name], _ = os.ReadFile(filepath.Join(f.cfg.StateDir, name))
	}
	cfg, err := f.s.deviceTLSConfig([]string{"nodes.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewUnstartedServer(f.s.Handler())
	edge.TLS = cfg
	edge.StartTLS()
	defer edge.Close()
	copyTransport := device.Transport.(*http.Transport).Clone()
	copyTransport.TLSClientConfig = copyTransport.TLSClientConfig.Clone()
	copyTransport.TLSClientConfig.ServerName = "nodes.example.test"
	defer copyTransport.CloseIdleConnections()
	request, _ := http.NewRequest("GET", edge.URL+"/v1/nodes/self", nil)
	response, err := (&http.Client{Transport: copyTransport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("old device lost access to new listener: %d node %s", response.StatusCode, node.ID)
	}
	for name, raw := range before {
		after, _ := os.ReadFile(filepath.Join(f.cfg.StateDir, name))
		if !bytes.Equal(raw, after) {
			t.Fatalf("existing identity changed: %s", name)
		}
	}
	second, err := f.s.deviceTLSConfig([]string{"nodes.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second.Certificates[0].Certificate[0], cfg.Certificates[0].Certificate[0]) {
		t.Fatal("listener identity replaced on restart")
	}
	if _, err = f.s.deviceTLSConfig([]string{"other.example.test"}); err == nil {
		t.Fatal("silently replaced existing listener identity")
	}
	if cfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatal("lost client certificate verification")
	}
}

func TestDeviceListenerAnonymousAndForeignDeviceCannotUseNodeRoutes(t *testing.T) {
	f := newFixture(t, "operator")
	_, device, _ := f.enroll(f.enrollment(60))
	cfg, err := f.s.deviceTLSConfig([]string{"nodes.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewUnstartedServer(f.s.Handler())
	edge.TLS = cfg
	edge.StartTLS()
	defer edge.Close()
	base := device.Transport.(*http.Transport).TLSClientConfig.Clone()
	base.ServerName = "nodes.example.test"
	base.Certificates = nil
	base.GetClientCertificate = nil
	anonymousTransport := &http.Transport{TLSClientConfig: base}
	defer anonymousTransport.CloseIdleConnections()
	anonymous := &http.Client{Transport: anonymousTransport}
	resp, err := anonymous.Get(edge.URL + "/v1/nodes/self")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous device route admitted: %d", resp.StatusCode)
	}
	foreign := newFixture(t, "operator")
	_, foreignDevice, _ := foreign.enroll(foreign.enrollment(60))
	foreignCert := foreignDevice.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	foreignTLS := base.Clone()
	foreignTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &foreignCert, nil }
	foreignTransport := &http.Transport{TLSClientConfig: foreignTLS}
	defer foreignTransport.CloseIdleConnections()
	if response, err := (&http.Client{Transport: foreignTransport}).Get(edge.URL + "/v1/nodes/self"); err == nil {
		response.Body.Close()
		t.Fatal("device certificate from another CA accepted")
	}
	// Installing the second listener must leave the existing endpoint usable.
	if status, _ := f.request(device, "", "GET", "/v1/nodes/self", "", nil); status != 200 {
		t.Fatalf("existing listener changed: %d", status)
	}
}
