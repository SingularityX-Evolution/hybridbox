package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestVolumeCLI(t *testing.T) {
	for _, tc := range []struct{ cmd, method, path string }{
		{"create data --size-bytes 4096", "POST", ""},
		{"create --name data --size-bytes 4096", "POST", ""},
		{"ls", "GET", ""}, {"list", "GET", ""}, {"get vol-data", "GET", "/vol-data"},
		{"rm vol-data -y", "DELETE", "/vol-data"}, {"delete vol-data --yes", "DELETE", "/vol-data"},
		{"recover-fence vol-data --writer-epoch 3 --yes", "POST", "/vol-data/recover-fence"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			cfg := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.Path != "/v1/volumes"+tc.path {
					t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
				}
				if tc.method == "POST" {
					if tc.path == "" {
						var q protocol.VolumeCreateRequest
						if json.NewDecoder(r.Body).Decode(&q) != nil || q.Name != "data" || q.SizeBytes != 4096 {
							t.Error(q)
						}
					} else {
						var q protocol.VolumeRecovery
						if json.NewDecoder(r.Body).Decode(&q) != nil || q.WriterEpoch != 3 {
							t.Error(q)
						}
					}
				}
				v := protocol.Volume{ID: "vol-data", Name: "data"}
				if tc.path == "" && tc.method == "GET" {
					_ = json.NewEncoder(w).Encode([]protocol.Volume{v})
				} else {
					_ = json.NewEncoder(w).Encode(v)
				}
			})
			out, _, err := callRemoteCLI(cfg, strings.Fields("volume "+tc.cmd+" --json"), "")
			if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, "vol-data") {
				t.Fatal(out, err)
			}
		})
	}
	config := remoteCLIConfig(t, func(w http.ResponseWriter, r *http.Request) { t.Error("invalid invocation reached server") })
	for _, args := range []string{"get ../other", "create bad --size-bytes 1", "recover-fence vol-one --yes", "recover-fence vol-one --writer-epoch 1", "delete vol-one"} {
		if _, _, err := callRemoteCLI(config, strings.Fields("volume "+args), ""); err == nil {
			t.Fatal(args)
		}
	}
}
