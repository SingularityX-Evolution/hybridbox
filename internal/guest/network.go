package guest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EndpointMapping preserves the service's original DNS name and TCP port. A
// private /etc/hosts is visible only inside the FUSE systemd unit. The helper
// proxy accepts on a reserved loopback address and connects to a dynamic SSH
// reverse port; it cannot choose or reach any host-side destination.
type EndpointMapping struct {
	Hostname    string `json:"hostname"`
	LoopbackIP  string `json:"loopback_ip"`
	Port        int    `json:"port"`
	ReversePort int    `json:"reverse_port"`
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidEndpointHostname(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func ValidateEndpointMappings(mappings []EndpointMapping) error {
	if len(mappings) == 0 || len(mappings) > 32 {
		return errors.New("storage needs 1..32 explicit endpoint mappings")
	}
	hosts := map[string]string{}
	listeners := map[string]bool{}
	for _, m := range mappings {
		ip := net.ParseIP(m.LoopbackIP).To4()
		if !ValidEndpointHostname(m.Hostname) || ip == nil || ip[0] != 127 || ip[1] != 80 || ip.String() != m.LoopbackIP {
			return errors.New("invalid storage endpoint mapping")
		}
		if m.Port < 1 || m.Port > 65535 || m.ReversePort < 1024 || m.ReversePort > 65535 {
			return errors.New("invalid storage endpoint port")
		}
		if prev, ok := hosts[m.Hostname]; ok && prev != m.LoopbackIP {
			return errors.New("conflicting storage hostname mapping")
		}
		hosts[m.Hostname] = m.LoopbackIP
		address := net.JoinHostPort(m.LoopbackIP, strconv.Itoa(m.Port))
		if listeners[address] {
			return errors.New("duplicate storage endpoint listener")
		}
		listeners[address] = true
	}
	return nil
}

func storageHosts(mappings []EndpointMapping) (string, error) {
	if err := ValidateEndpointMappings(mappings); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("127.0.0.1 localhost\n::1 localhost ip6-localhost\n")
	seen := map[string]bool{}
	for _, m := range mappings {
		if !seen[m.Hostname] {
			fmt.Fprintf(&b, "%s %s\n", m.LoopbackIP, m.Hostname)
			seen[m.Hostname] = true
		}
	}
	return b.String(), nil
}

func networkUnit(dir string) string { return "sbx-net-" + filepath.Base(dir) }

// A reconnect may change the dynamic reverse port but never the approved
// route or its private address. The daemon retains its original hosts file.
func sameStorageEndpoints(old, next []EndpointMapping) bool {
	if len(old) != len(next) {
		return false
	}
	routes := map[EndpointMapping]bool{}
	for _, m := range old {
		m.ReversePort = 0
		routes[m] = true
	}
	for _, m := range next {
		m.ReversePort = 0
		if !routes[m] {
			return false
		}
	}
	return true
}

func storageListenersReady(ctx context.Context, mappings []EndpointMapping) bool {
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	for _, m := range mappings {
		for _, addr := range []string{net.JoinHostPort(m.LoopbackIP, strconv.Itoa(m.Port)), net.JoinHostPort("127.0.0.1", strconv.Itoa(m.ReversePort))} {
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				return false
			}
			_ = conn.Close()
		}
	}
	return true
}

func prepareStorageNetwork(ctx context.Context, dir string, mappings []EndpointMapping) error {
	hosts, err := storageHosts(mappings)
	if err != nil {
		return err
	}
	request, _ := json.Marshal(Request{Action: "serve-storage-network", Network: mappings})
	path := filepath.Join(dir, "network.json")
	existing, _ := os.ReadFile(path)
	if string(existing) == string(request) && quietCommand(ctx, "/usr/bin/systemctl", "is-active", "--quiet", networkUnit(dir)) == nil && storageListenersReady(ctx, mappings) {
		return nil
	}
	if err = quietCommand(ctx, "/usr/bin/systemctl", "stop", networkUnit(dir)); err != nil {
		// A first mount has no unit. The subsequent bind is the authoritative check.
	}
	if err = os.WriteFile(path, request, 0600); err != nil {
		return err
	}
	// Preserve the inode: a running FUSE unit may have bind-mounted this file.
	if err = os.WriteFile(filepath.Join(dir, "hosts"), []byte(hosts), 0644); err != nil {
		return err
	}
	args := []string{"--quiet", "--collect", "--unit=" + networkUnit(dir),
		"--property=Type=exec", "--property=StandardInput=file:" + path,
		"--property=StandardOutput=null", "--property=StandardError=null", "--", HelperPath}
	if err = quietCommand(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return errors.New("storage network unit failed")
	}
	for i := 0; i < 50; i++ {
		if storageListenersReady(ctx, mappings) && quietCommand(ctx, "/usr/bin/systemctl", "is-active", "--quiet", networkUnit(dir)) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("storage network listener not ready")
}

func serveStorageNetwork(parent context.Context, mappings []EndpointMapping) error {
	return listenStorageNetwork(parent, mappings, net.Listen)
}

func listenStorageNetwork(parent context.Context, mappings []EndpointMapping, listen func(string, string) (net.Listener, error)) error {
	if err := ValidateEndpointMappings(mappings); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for _, m := range mappings {
		l, err := listen("tcp", net.JoinHostPort(m.LoopbackIP, strconv.Itoa(m.Port)))
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
	}
	var workers sync.WaitGroup
	for i, l := range listeners {
		m := mappings[i]
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer cancel()
			for {
				a, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer a.Close()
					b, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.ReversePort)))
					if err != nil {
						return
					}
					defer b.Close()
					copyBoth(ctx, a, b)
				}()
			}
		}()
	}
	<-ctx.Done()
	for _, l := range listeners {
		_ = l.Close()
	}
	workers.Wait()
	return nil
}
