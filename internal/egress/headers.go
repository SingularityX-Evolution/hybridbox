package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
)

// net/http drops the complete response Connection header if it contains
// "close", including other nominated hop headers. Capture only the bounded
// header prefix before that normalization so those names can still be removed.
// This observes bytes; it never rewrites the stream or parses CONNECT traffic.
type responseHeadersKey struct{}
type responseHeaders struct {
	mu       sync.Mutex
	pending  []byte
	hopNames []string
	finished bool
	err      error
	interim  int
}

func (h *responseHeaders) observe(data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(data) > 0 && !h.finished {
		b := data[0]
		data = data[1:]
		h.pending = append(h.pending, b)
		if len(h.pending) > 32<<10 {
			h.err, h.finished = errors.New("upstream headers exceed bound"), true
			return
		}
		if !bytes.HasSuffix(h.pending, []byte("\r\n\r\n")) && !bytes.HasSuffix(h.pending, []byte("\n\n")) {
			continue
		}
		reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(h.pending)))
		line, e := reader.ReadLine()
		fields := strings.Fields(line)
		if e != nil || len(fields) < 2 {
			h.err, h.finished = errors.New("invalid upstream status"), true
			return
		}
		code, e := strconv.Atoi(fields[1])
		if e != nil {
			h.err, h.finished = errors.New("invalid upstream status"), true
			return
		}
		headers, e := reader.ReadMIMEHeader()
		if e != nil {
			h.err, h.finished = errors.New("invalid upstream headers"), true
			return
		}
		h.pending = nil
		if code >= 100 && code < 200 && code != 101 {
			h.interim++
			if h.interim > 8 {
				h.err, h.finished = errors.New("too many interim responses"), true
			}
			continue
		}
		for _, value := range headers.Values("Connection") {
			for _, name := range strings.Split(value, ",") {
				h.hopNames = append(h.hopNames, strings.TrimSpace(name))
			}
		}
		h.finished = true
	}
}
func (h *responseHeaders) strip(header http.Header) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil || !h.finished {
		return denied("invalid_upstream_headers")
	}
	for _, name := range h.hopNames {
		header.Del(name)
	}
	return nil
}

type headerCaptureConn struct {
	net.Conn
	headers *responseHeaders
}

func (c *headerCaptureConn) Read(data []byte) (int, error) {
	n, e := c.Conn.Read(data)
	c.headers.observe(data[:n])
	return n, e
}
func captureResponseHeaders(ctx context.Context, conn net.Conn) net.Conn {
	if h, ok := ctx.Value(responseHeadersKey{}).(*responseHeaders); ok {
		return &headerCaptureConn{Conn: conn, headers: h}
	}
	return conn
}
