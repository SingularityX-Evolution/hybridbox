//go:build darwin

package agent

import (
	"context"
	"fmt"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
)

type capacityProbeRunner struct{}

func (capacityProbeRunner) Run(_ context.Context, _ []string, _ []byte, name string, args ...string) ([]byte, error) {
	switch name {
	case "limactl":
		return []byte("limactl version 2.2.1"), nil
	case "/usr/bin/sandbox-exec":
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected command %s %v", name, args)
}

func TestLegacyNodeStatusUsesRuntimeCapacityWithoutLease(t *testing.T) {
	a, _, _, _ := fixture(t)
	a.cfg.MaxVMs, a.cfg.MaxDiskGiB = 6, 40
	cfg := a.cfg.macVZConfig()
	cfg.Runner = capacityProbeRunner{}
	rt := macvz.New(cfg)
	a.runtimes[nativeRuntime()] = rt
	a.capabilities = []protocol.Capability{rt.Probe(t.Context())}
	status := a.nodeStatus(t.Context())
	if status == nil || status.Limits.MaxVMs != 6 || status.Limits.MaxDiskGiB != 40 {
		t.Fatalf("unexpected node status %+v", status)
	}
	if cfg.NodeLimits != nil || a.cfg.Limits != nil || a.leasePath("/report") != "/report" {
		t.Fatal("legacy capacity enabled managed leases")
	}
}
