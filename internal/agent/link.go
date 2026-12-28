//go:build !windows

package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
)

type LinkConfig struct {
	Track          func(func() (net.Conn, error)) (net.Conn, error)
	GrantPublicKey ed25519.PublicKey
	StateDir       string
	NodeID         string
	Server         *transport.Server
	Endpoint       func(context.Context, string) (protocol.GuestEndpoint, error)
	// Connection uses the enrolled node's mTLS identity, and the node's tailcat
	// key, to request a grant for a control-plane registered link.
	Connection func(context.Context, protocol.Link, string) (protocol.Connection, error)
}
type LinkManager struct {
	cfg   LinkConfig
	mu    sync.Mutex
	links map[string]*linkHandle
}
type linkHandle struct {
	spec       protocol.Link
	ctx        context.Context
	cancel     context.CancelFunc
	closer     guest.ReverseTunnel
	listener   net.Listener
	path       string
	mu         sync.Mutex
	once       sync.Once
	client     *transport.Client
	targetNode string
	epoch      int64
	connection protocol.Connection
	err        error
}

func NewLinkManager(cfg LinkConfig) (*LinkManager, error) {
	if len(cfg.GrantPublicKey) != ed25519.PublicKeySize || cfg.Server == nil || cfg.Endpoint == nil || cfg.Connection == nil || !protocol.ValidID(cfg.NodeID) || cfg.StateDir == "" {
		return nil, errors.New("link manager configuration incomplete")
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.StateDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("link state directory must be private")
	}
	return &LinkManager{cfg: cfg, links: map[string]*linkHandle{}}, nil
}

// Sync takes only links whose source sandbox belongs to this node. The parent
// reconciler filters that inventory using its authoritative desired snapshot.
// A removed/revoked/changed link closes its listener, SSH connection and streams.
func (m *LinkManager) Sync(ctx context.Context, links []protocol.Link) map[string]error {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]protocol.Link{}
	failures := map[string]error{}
	for _, l := range links {
		if !l.Revoked {
			want[l.ID] = l
		}
	}
	for id, h := range m.links {
		l, ok := want[id]
		if !ok || l != h.spec || h.ctx.Err() != nil {
			h.close()
			delete(m.links, id)
		}
	}
	for id, l := range want {
		if h, ok := m.links[id]; ok {
			h.mu.Lock()
			err := h.err
			h.mu.Unlock()
			if err != nil {
				failures[id] = err
			}
			continue
		}
		h, err := m.start(ctx, l)
		if err != nil {
			failures[id] = err
			continue
		}
		m.links[id] = h
	}
	return failures
}
func (m *LinkManager) start(parent context.Context, l protocol.Link) (*linkHandle, error) {
	if !protocol.ValidID(l.ID) || !protocol.ValidID(l.SourceSandboxID) || !protocol.ValidID(l.TargetSandboxID) || !protocol.ValidID(l.ServiceID) {
		return nil, errors.New("invalid link identity")
	}
	endpointCtx, endpointCancel := context.WithTimeout(parent, 15*time.Second)
	endpoint, err := m.cfg.Endpoint(endpointCtx, l.SourceSandboxID)
	endpointCancel()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	h := &linkHandle{spec: l, ctx: ctx, cancel: cancel, path: filepath.Join(m.cfg.StateDir, l.ID+".sock")}
	// Only remove a stale socket created at the exact managed path. Never follow
	// symlinks or remove unrelated files to make a listener start.
	if info, err := os.Lstat(h.path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			cancel()
			return nil, errors.New("link socket path occupied")
		}
		if err = os.Remove(h.path); err != nil {
			cancel()
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		cancel()
		return nil, err
	}
	h.listener, err = net.Listen("unix", h.path)
	if err != nil {
		cancel()
		return nil, err
	}
	if err = os.Chmod(h.path, 0600); err != nil {
		h.close()
		return nil, err
	}
	refresh := func() error {
		requestCtx, requestCancel := context.WithTimeout(ctx, 15*time.Second)
		defer requestCancel()
		connection, err := m.cfg.Connection(requestCtx, l, m.cfg.Server.PeerKey())
		if err != nil {
			return err
		}
		return m.installConnection(h, connection)
	}
	if err = refresh(); err != nil {
		h.close()
		return nil, err
	}
	h.closer, err = guest.NewSSH(endpoint).ReverseForward(ctx, l.ListenPort, h.path)
	if err != nil {
		h.close()
		return nil, err
	}
	go func() {
		select {
		case <-h.closer.Done():
			h.cancel()
		case <-ctx.Done():
		}
	}()
	go func() {
		_ = transport.Forward(ctx, h.listener, func(ctx context.Context) (net.Conn, error) {
			h.mu.Lock()
			client := h.client
			connection := h.connection
			lastErr := h.err
			h.mu.Unlock()
			if lastErr != nil {
				return nil, lastErr
			}
			dial := func() (net.Conn, error) { return client.Connect(ctx, connection.Grant) }
			if m.cfg.Track != nil {
				return m.cfg.Track(dial)
			}
			return dial()
		})
		h.cancel()
	}()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		defer h.close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := refresh(); err != nil {
					h.mu.Lock()
					h.err = fmt.Errorf("link authorization renewal unavailable")
					h.mu.Unlock()
				}
			}
		}
	}()
	return h, nil
}

// A lease change may retire shared sessions, so verify the grant and its
// link binding before using the epoch for transport selection.
func (m *LinkManager) installConnection(h *linkHandle, conn protocol.Connection) error {
	g, err := authz.Verify(m.cfg.GrantPublicKey, conn.Grant, time.Now())
	l := h.spec
	if err != nil || conn.Address == "" || g.Action != "connect" || g.LinkID != l.ID ||
		g.Project != l.Project || g.Actor != l.Owner || g.SourceNodeID != m.cfg.NodeID ||
		g.SourcePeerKey != m.cfg.Server.PeerKey() || g.SourceSandboxID != l.SourceSandboxID ||
		g.TargetSandboxID != l.TargetSandboxID || g.ServiceID != l.ServiceID {
		return errors.New("invalid link grant")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil {
		return h.ctx.Err()
	}
	if g.TargetNodeID == h.targetNode && g.TargetLeaseEpoch < h.epoch {
		return errors.New("stale link lease")
	}
	if h.client == nil || h.connection.Address != conn.Address || h.epoch != g.TargetLeaseEpoch || h.targetNode != g.TargetNodeID {
		if h.client != nil {
			_ = h.client.Close()
		}
		h.targetNode, h.epoch = g.TargetNodeID, g.TargetLeaseEpoch
		h.client = m.cfg.Server.ClientForLease(conn.Address, h.epoch)
	}
	h.connection = conn
	h.err = nil
	return nil
}

func (h *linkHandle) close() {
	h.once.Do(func() {
		h.cancel()
		if h.closer != nil {
			_ = h.closer.Close()
		}
		if h.listener != nil {
			_ = h.listener.Close()
		}
		h.mu.Lock()
		if h.client != nil {
			_ = h.client.Close()
		}
		h.mu.Unlock()
		_ = os.Remove(h.path)
	})
}
func (m *LinkManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, h := range m.links {
		h.close()
		delete(m.links, id)
	}
	return nil
}
