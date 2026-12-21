package egress

import (
	"net/http"
	"strings"
	"testing"
)

func TestResponseHopCaptureSurvivesFragmentationAndInterimResponses(t *testing.T) {
	for _, endings := range []string{"\r\n", "\n"} {
		raw := strings.Join([]string{"HTTP/1.1 100 Continue", "", "HTTP/1.1 200 OK", "Connection: close, X-Private-Hop", "X-Private-Hop: hidden", "Content-Length: 4", "", "body"}, endings)
		var captured responseHeaders
		for i := range []byte(raw) {
			captured.observe([]byte(raw[i : i+1]))
		}
		header := http.Header{"X-Private-Hop": {"hidden"}, "Content-Type": {"text/plain"}}
		if e := captured.strip(header); e != nil || header.Get("X-Private-Hop") != "" || header.Get("Content-Type") != "text/plain" {
			t.Fatalf("header normalization lost hop metadata: %v %#v", e, header)
		}
	}
}

func TestResponseHopCaptureIsBoundedAndFailsClosed(t *testing.T) {
	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nX-Large: " + strings.Repeat("x", 33<<10),
		strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 9),
		"HTTP/1.1 invalid\r\n\r\n",
		"HTTP/1.1 200 OK\r\nHeader-With-No-Value\r\n\r\n",
	} {
		var captured responseHeaders
		captured.observe([]byte(raw))
		if e := captured.strip(http.Header{}); e == nil {
			t.Fatal("malformed or oversized header accepted")
		}
		if len(captured.pending) > 32<<10+1 {
			t.Fatal("unbounded header capture")
		}
	}
}
