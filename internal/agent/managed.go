package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

func (a *agent) leasePath(path string) string {
	if a.cfg.Limits == nil {
		return path
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return path + "?instance_id=" + url.QueryEscape(a.instanceID) + fmt.Sprintf("&lease_epoch=%d", a.lease.Epoch)
}

func (a *agent) maintainIdentity(ctx context.Context) error {
	if time.Now().After(a.nextRenew) {
		if err := a.renewCertificate(ctx); err != nil {
			return err
		}
		a.nextRenew = time.Now().Add(time.Hour)
	}
	a.mu.RLock()
	lease := a.lease
	a.mu.RUnlock()
	if lease.Epoch != 0 && time.Until(lease.ExpiresAt) > 5*time.Second {
		return nil
	}
	req, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var renewed protocol.NodeLease
	if err := a.control.Do(req, "POST", "/v1/nodes/self/lease", protocol.NodeLeaseRequest{InstanceID: a.instanceID}, &renewed, ""); err != nil {
		return err
	}
	if renewed.InstanceID != a.instanceID || renewed.Epoch < 1 || !time.Now().Before(renewed.ExpiresAt) {
		return &fatalSync{"control returned invalid node lease"}
	}
	a.mu.Lock()
	if a.lease.Epoch != renewed.Epoch {
		a.cancelDrainLocked()
		a.refreshed = time.Time{}
		if a.activeCancel != nil {
			a.activeCancel()
		}
	}
	a.lease = renewed
	a.mu.Unlock()
	return nil
}

func (a *agent) renewCertificate(ctx context.Context) error {
	cfg := a.cfg.Client
	current, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(current.Certificate[0])
	if err != nil {
		return err
	}
	if time.Until(leaf.NotAfter) > 14*24*time.Hour {
		return nil
	}
	private, ok := current.PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return errors.New("device identity must be Ed25519")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, private)
	if err != nil {
		return err
	}
	req, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out protocol.DeviceRenewResponse
	if err = a.control.Do(req, "POST", "/v1/nodes/self/certificate/renew", protocol.DeviceRenewRequest{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}, &out, ""); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(out.Certificate))
	if block == nil {
		return errors.New("invalid renewed device certificate")
	}
	renewed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := renewed.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(private.Public()) || renewed.Subject.CommonName != cfg.NodeID {
		return errors.New("renewed device identity differs")
	}
	ca, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid device CA")
	}
	if _, err = renewed.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return err
	}
	if err = runtimeutil.AtomicWrite(cfg.CertFile, []byte(out.Certificate), 0600); err != nil {
		return err
	}
	a.control.Close() // Only idle HTTP connections; active requests keep their TLS session.
	return nil
}

const transportDisabled = "node transport is not configured"

func (a *agent) nodeStatus(ctx context.Context) *protocol.NodeStatus {
	native := nativeRuntime()
	limits := protocol.DefaultNodeLimits()
	if a.cfg.Limits != nil {
		limits = *a.cfg.Limits
	}
	s := &protocol.NodeStatus{Platform: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: a.cfg.Build.Version, Phase: "ready",
		Limits: limits, Environments: a.cfg.PublishedEnvironments, CheckedAt: time.Now()}
	for _, c := range a.capabilities {
		if c.Runtime == "mac-vz" && c.Available && c.EphemeralWorkDiskSupported {
			s.EphemeralWorkDiskSupported = true
		}
		if c.Runtime != native || !c.Available || !c.NetworkIsolation || c.Topology == nil {
			continue
		}
		topology := *c.Topology
		topology.VMLimits = topology.VMLimits.Intersect(a.cfg.VMLimits).Intersect(limits.VMLimits)
		if a.cfg.Limits != nil {
			topology.AllocatableVCPU = min(topology.AllocatableVCPU, limits.MaxVCPU)
			topology.AllocatableMemoryMiB = min(topology.AllocatableMemoryMiB, limits.MaxMemoryMiB)
			topology.VMLimits = topology.VMLimits.Intersect(protocol.VMLimits{
				MaxVCPUPerVM: topology.AllocatableVCPU, MaxMemoryMiBPerVM: topology.AllocatableMemoryMiB, MaxDiskGiBPerVM: limits.MaxDiskGiB})
		} else {
			if c.ResourceLimits != nil {
				s.Limits = *c.ResourceLimits
			}
			s.Limits.MaxVCPU, s.Limits.MaxMemoryMiB = topology.AllocatableVCPU, topology.AllocatableMemoryMiB
		}
		s.NodeCapabilities = &topology
		break
	}
	_, reportsPool := a.runtimes[native].(protocol.WarmPoolRuntime)
	if s.NodeCapabilities == nil && a.cfg.Limits == nil && !reportsPool && a.cfg.CoWMode == "" {
		return nil
	}
	if len(s.Environments) == 0 && a.cfg.Limits == nil {
		// The legacy node's recipes remain local. A private path never belongs
		// in the public catalog or in a controller inventory.
		s.Phase, s.Reason = "notready", "node recipes are locally managed"
	}
	if s.NodeCapabilities == nil {
		s.Phase, s.Reason = "blocked", "native runtime or host network isolation unavailable"
	}
	if a.cfg.Limits != nil && a.transport == nil {
		s.Phase, s.Reason = "blocked", transportDisabled
	}
	if rt, ok := a.runtimes[native].(interface {
		Capacity(context.Context) (protocol.NodeCapacity, error)
	}); ok && (s.NodeCapabilities != nil || a.cfg.Limits != nil) {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		capacity, err := rt.Capacity(probe)
		cancel()
		s.Capacity = capacity
		if mac, ok := rt.(*macvz.Adapter); ok && err == nil && s.EphemeralWorkDiskSupported {
			inspect, done := context.WithTimeout(ctx, 2*time.Second)
			report, e := mac.Rollback(inspect, "", nil, nil)
			done()
			if e == nil {
				s.EphemeralUsage = &protocol.EphemeralUsage{Snapshot: report.Snapshot, Slots: new(int), DiskBytes: new(int64)}
			}
		}
		if errors.Is(err, macvz.ErrCapacityBusy) || errors.Is(err, context.DeadlineExceeded) {
			s.Phase, s.Reason = "busy", "runtime operation in progress"
		} else if err != nil {
			s.Phase, s.Reason = "blocked", "target node capacity inspection failed"
		} else if capacity.DiskFreeBytes < int64(s.Limits.MinFreeDiskGiB)*runtimeutil.GiB {
			s.Phase, s.Reason = "blocked", "target node free disk is below its reserve"
		}
	} else {
		s.Phase, s.Reason = "blocked", "node capacity inspection is unavailable"
	}
	return s
}
