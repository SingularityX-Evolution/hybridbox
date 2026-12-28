package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestExecErrorRedactsAndPreservesCause(t *testing.T) {
	for _, tc := range []struct{ data, stage, reason string }{
		{"", "result_len", "eof"},
		{"a", "result_len", "short_read"},
		{"\x00\x00\x00\x00", "result_len", "invalid_size"},
		{"\x00\x00\x00\x05xx", "result_body", "short_read"},
		{"\x00\x00\x00\x01{", "result_decode", "invalid_json"},
	} {
		var response response
		err := readFrame(bytes.NewBufferString(tc.data), &response)
		var e *ExecError
		if !errors.As(execError(t.Context(), "dial", err), &e) || e.Stage() != tc.stage || e.Reason() != tc.reason {
			t.Fatal(e)
		}
	}
	for _, stage := range []string{"dial", "header_write", "result_body", "guest_unknown", "missing_result", "rejected_pre_dispatch"} {
		err := execError(t.Context(), stage, fmt.Errorf("sensitive: %w", context.DeadlineExceeded))
		if strings.Contains(err.Error(), "sensitive") || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "retryable=false") {
			t.Fatal("lost classification")
		}
	}
}
