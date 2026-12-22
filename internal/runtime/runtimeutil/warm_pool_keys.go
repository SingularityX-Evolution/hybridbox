package runtimeutil

import (
	"encoding/base64"
	"regexp"
	"strings"
)

type WarmClaim struct {
	SandboxID     string `json:"sandbox_id"`
	AuthorizedKey string `json:"authorized_key"`
	Entropy       []byte `json:"entropy"`
}

var WarmBootID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

// Accept exactly one option-free SSH ed25519 key. Strip the key comment
// before installing either authorized_keys or the host pin.
func WarmKey(line string) string {
	line = strings.TrimSuffix(line, "\n")
	f := strings.Fields(line)
	if strings.ContainsAny(line, "\r\n\x00") || len(f) < 2 || f[0] != "ssh-ed25519" || len(f[1]) != 68 {
		return ""
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil || len(raw) != 51 || string(raw[:19]) != "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" {
		return ""
	}
	return f[0] + " " + f[1]
}
