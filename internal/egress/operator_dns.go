package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/http"
	"net/netip"
)

// Resolve A records over authenticated DoH through the SAME CONNECT proxy.
// The transport never sees a system resolver, environment proxy or redirect.
// After validating every answer we CONNECT to the checked IP, not the name.
func (r *localRoute) lookup(ctx context.Context, d Dialer, host string) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, errUnavailable
	}
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, errUnavailable
	}
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	b, err := m.Pack()
	if err != nil {
		return nil, errUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+r.anchor.DNS+"/dns-query", bytes.NewReader(b))
	if err != nil {
		return nil, errUnavailable
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	// RoundTrip can detach the dial context. Retain the per-request deadline for the proxy handshake.
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192, DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return r.dialDNS(ctx, d) }}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/dns-message" {
		return nil, errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || len(raw) >= 65536 {
		return nil, errUnavailable
	}
	var resp dnsmessage.Message
	if resp.Unpack(raw) != nil || resp.ID != m.ID || !resp.Response || resp.Truncated || resp.RCode != dnsmessage.RCodeSuccess || len(resp.Questions) != 1 || resp.Questions[0] != q {
		return nil, errUnavailable
	}
	return checkedAnswers(name, resp.Answers)
}

func checkedAnswers(name dnsmessage.Name, answers []dnsmessage.Resource) ([]netip.Addr, error) {
	if len(answers) == 0 || len(answers) > 64 {
		return nil, errUnavailable
	}
	var ips []netip.Addr
	for _, rr := range answers {
		if rr.Header.Class != dnsmessage.ClassINET || rr.Header.Name != name {
			return nil, errUnavailable
		}
		switch v := rr.Body.(type) {
		case *dnsmessage.CNAMEResource:
			if len(ips) > 0 {
				return nil, errUnavailable
			}
			name = v.CNAME
			h, err := hostname(name.String())
			if err != nil || localName(h) {
				return nil, errUnavailable
			}
		case *dnsmessage.AResource:
			a := netip.AddrFrom4(v.A)
			if !publicAddress(a) {
				return nil, errUnavailable
			}
			ips = append(ips, a)
		default:
			return nil, errUnavailable
		}
	}
	if len(ips) == 0 {
		return nil, errUnavailable
	}
	return ips, nil
}
