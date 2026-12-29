package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coder/websocket"
)

// OpenCreator uses the same TLS trust, proxy rules and redirect policy as Do.
// A dedicated HTTP/1.1 upgrade gives this generation its own TCP lifetime.
func (c *Client) OpenCreator(ctx context.Context) (*websocket.Conn, error) {
	base, ok := c.http.Transport.(*http.Transport)
	if !ok || c.cfg.Token == "" {
		return nil, errors.New("personal creator credentials required")
	}
	// The discovery request may already have populated ALPN with h2.
	tr := base.Clone()
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	tr.TLSNextProto = nil
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	defer tr.CloseIdleConnections()
	h := http.Header{}
	h.Set("Authorization", "Bearer "+c.cfg.Token)
	if c.cfg.Project != "" {
		h.Set("X-HBX-Project", c.cfg.Project)
	}
	ws, res, err := websocket.Dial(ctx, c.cfg.URL+protocol.CreatorSessionPath, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr, CheckRedirect: c.http.CheckRedirect}, HTTPHeader: h,
	})
	if err != nil && res != nil {
		return nil, &Error{Status: res.StatusCode, Code: "session_handshake"}
	}
	return ws, err
}

func (c *Client) CreatorAccepted(body any, epoch int64) {
	if c.OnRegistration != nil {
		u, _ := url.Parse(c.cfg.URL + protocol.CreatorSessionPath)
		c.OnRegistration(u, body, strconv.FormatInt(epoch, 10))
	}
}
