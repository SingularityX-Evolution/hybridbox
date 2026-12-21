package websso

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/guestfiles"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Opt-in read-only measurement against an existing authorized VM. It verifies
// the real user token and uses the production grant/transport, never a synthetic
// browser cookie or a test IdP. This measures backend components, not browser UI.
func TestFilesLiveReadOnlyTiming(t *testing.T) {
	if os.Getenv("SBX_FILES_LIVE_READ_ONLY") != "1" {
		t.Skip("requires explicit existing-VM read-only acceptance configuration")
	}
	cfg, err := ReadConfig(os.Getenv("SBX_FILES_GATEWAY_CONFIG"))
	if err != nil {
		t.Fatal("private gateway configuration unavailable")
	}
	credentials, err := client.Load(os.Getenv("SBX_FILES_CLIENT_CONFIG"))
	if err != nil || credentials.Token == "" || credentials.URL != cfg.ControlURL || credentials.CAFile != cfg.ControlCAFile {
		t.Fatal("matching existing private user session required")
	}
	id := os.Getenv("SBX_FILES_SANDBOX")
	if !protocol.ValidID(id) {
		t.Fatal("explicit existing sandbox ID required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, err := New(ctx, cfg)
	if err != nil {
		t.Fatal("gateway initialization failed; sensitive diagnostics withheld")
	}
	defer s.Close()
	type sample struct {
		Path       string  `json:"path"`
		Cold       bool    `json:"cold"`
		IdentityMS float64 `json:"identity_ms"`
		GrantMS    float64 `json:"grant_ms"`
		ExecMS     float64 `json:"exec_ms"`
		TotalMS    float64 `json:"total_ms"`
		Entries    int     `json:"entries"`
	}
	var peer fileClient
	var grantExpiry time.Time
	defer func() {
		if peer != nil {
			_ = peer.Close()
		}
	}()
	var samples []sample
	for i, path := range []string{"/workspace", "/workspace", "/data/demo", "/workspace", "/data/demo"} {
		start := time.Now()
		identity, err := s.identity(ctx, credentials.Token)
		if err != nil || (identity.Role != "owner" && identity.Role != "operator") {
			t.Fatal("live user identity unavailable; no file operation attempted")
		}
		row := sample{Path: path, Cold: i == 0, IdentityMS: float64(time.Since(start).Microseconds()) / 1000}
		if peer == nil {
			grantStart := time.Now()
			peer, grantExpiry, err = s.openFiles(ctx, credentials.Token, identity, id)
			if err != nil {
				t.Fatal("live file grant unavailable; no execution retry")
			}
			row.GrantMS = float64(time.Since(grantStart).Microseconds()) / 1000
		}
		execCtx, stop := context.WithDeadline(ctx, grantExpiry)
		execStart := time.Now()
		result, err := peer.Exec(execCtx, protocol.ExecRequest{Argv: []string{"python3", "-c", guestfiles.Script, path, "list"}, TimeoutSeconds: 30})
		stop()
		if err != nil || result.State != "completed" || result.ExitCode != 0 {
			t.Fatal("live directory read did not complete; no automatic retry")
		}
		row.ExecMS = float64(time.Since(execStart).Microseconds()) / 1000
		var listing struct {
			Path    string            `json:"path"`
			Entries []json.RawMessage `json:"entries"`
		}
		if json.Unmarshal(result.Stdout, &listing) != nil || listing.Path != path || listing.Entries == nil || len(listing.Entries) > 200 {
			t.Fatal("live listing shape mismatch; content withheld")
		}
		row.Entries = len(listing.Entries)
		row.TotalMS = float64(time.Since(start).Microseconds()) / 1000
		samples = append(samples, row)
	}
	raw, err := json.MarshalIndent(map[string]any{"evidence_level": "real_identity_grant_transport_guest_components", "browser_latency_measured": false, "samples": samples}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if output := os.Getenv("SBX_FILES_TIMING_OUTPUT"); output != "" {
		if err := os.WriteFile(output, append(raw, '\n'), 0600); err != nil {
			t.Fatal("could not save timing evidence")
		}
	}
	t.Log(string(raw))
}
