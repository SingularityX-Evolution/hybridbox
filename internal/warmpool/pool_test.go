package warmpool

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for !f() {
		if time.Now().After(until) {
			t.Fatal("pool transition timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

type harness struct {
	Manager
	spec                     protocol.WarmPoolBucket
	env                      protocol.Environment
	backend                  Backend
	capacity                 atomic.Value
	boots, claims, destroyed atomic.Int32
	fail                     atomic.Bool
	ids                      sync.Map
}

func fixture(t *testing.T) *harness {
	h := &harness{
		spec: protocol.WarmPoolBucket{Environment: "dev", VCPU: 2, MemoryMiB: 2048, DiskGiB: 4, Target: 1},
		env:  protocol.Environment{ID: "dev", Arch: runtime.GOARCH},
	}
	h.capacity.Store(protocol.NodeCapacity{TotalVCPU: 16, TotalMemoryMiB: 32768, DiskFreeBytes: 100 << 30})
	h.backend = Backend{Runtime: "mac-vz", Limits: protocol.DefaultNodeLimits(),
		Capacity: func(context.Context) (protocol.NodeCapacity, error) {
			return h.capacity.Load().(protocol.NodeCapacity), nil
		},
		Boot: func(_ context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
			if !Eligible(s) || s.NetworkPolicy != nil || s.WorkloadIdentity != nil || s.Project != "" || s.Owner != "" || s.WorkDiskID != s.ID {
				t.Error("nonblank machine")
			}
			h.boots.Add(1)
			return protocol.RuntimeState{ID: s.ID, BootID: s.ID, State: "running", Ready: true}, nil
		},
		Claim: func(_ context.Context, vm VM, s protocol.Sandbox) (protocol.RuntimeState, error) {
			if _, ok := h.ids.LoadOrStore(vm.Blank.ID, true); ok {
				t.Error("double claim")
			}
			h.claims.Add(1)
			if h.fail.Load() {
				return protocol.RuntimeState{}, errors.New("guest failed")
			}
			return protocol.RuntimeState{ID: s.ID, BootID: vm.BootID, State: "running", Ready: true}, nil
		},
		Destroy: func(ctx context.Context, s protocol.Sandbox) error {
			if ctx.Err() != nil {
				t.Error("canceled cleanup")
			}
			h.destroyed.Add(1)
			return nil
		},
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}
func (h *harness) start(t *testing.T) {
	if err := h.Configure(t.Context(), []protocol.WarmPoolBucket{h.spec}, map[string]protocol.Environment{"dev": h.env}, h.backend); err != nil {
		t.Fatal(err)
	}
}
func (h *harness) ready() bool { return h.Status().Buckets[0].Ready == 1 }
func (h *harness) target() protocol.Sandbox {
	return protocol.Sandbox{ID: protocol.NewID("tenant"), WorkDiskID: protocol.NewID("work"), Name: "dev", NodeID: "node", Runtime: "mac-vz", Environment: h.env, Resources: resources(h.spec)}
}

func TestTenClaimsOneBlank(t *testing.T) {
	h := fixture(t)
	boot := h.backend.Boot
	gate := make(chan struct{})
	h.backend.Boot = func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
		if h.boots.Load() > 0 {
			select {
			case <-gate:
			case <-ctx.Done():
				return protocol.RuntimeState{}, ctx.Err()
			}
		}
		return boot(ctx, s)
	}
	h.start(t)
	waitFor(t, h.ready)
	var wg sync.WaitGroup
	var won atomic.Int32
	for range 10 {
		wg.Go(func() {
			s := h.target()
			state, ok, err := h.Claim(t.Context(), s)
			if err != nil {
				t.Error(err)
			}
			if ok {
				won.Add(1)
				if state.ID != s.ID {
					t.Error("wrong target")
				}
			} else if state.ID != "" {
				t.Error("dirty miss")
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || h.claims.Load() != 1 {
		t.Fatal(won.Load())
	}
	close(gate)
	waitFor(t, h.ready)
	if err := h.Close(); err != nil || h.destroyed.Load() != 1 || h.boots.Load() != 2 {
		t.Fatal(err, h.destroyed.Load())
	}
}

func TestMissFailureAndNoRecycle(t *testing.T) {
	h := fixture(t)
	h.start(t)
	waitFor(t, h.ready)
	for _, change := range []func(*protocol.Sandbox){
		func(s *protocol.Sandbox) { s.Resources.DiskGiB++ },
		func(s *protocol.Sandbox) { s.Environment.Image = "other" },
		func(s *protocol.Sandbox) { s.NetworkPolicy = &protocol.NetworkPolicy{AllowPublicInternet: true} },
		func(s *protocol.Sandbox) { s.Mounts = []protocol.Mount{{Dataset: "data"}} },
		func(s *protocol.Sandbox) { s.TrustedLab = true },
	} {
		s := h.target()
		change(&s)
		if state, ok, err := h.Claim(t.Context(), s); ok || err != nil || state.ID != "" {
			t.Fatal("unsafe match")
		}
	}
	h.fail.Store(true)
	if _, ok, err := h.Claim(t.Context(), h.target()); ok || err == nil || h.destroyed.Load() != 1 {
		t.Fatal("failed claim was not destroyed")
	}
	h.fail.Store(false)
	waitFor(t, h.ready)
	if _, ok, err := h.Claim(t.Context(), h.target()); !ok || err != nil {
		t.Fatal("replacement unavailable")
	}
}

func TestPressureEvictsOnlyIdle(t *testing.T) {
	for _, pressure := range []protocol.NodeCapacity{
		{TotalVCPU: 4, TotalMemoryMiB: 8192, AllocatedVCPU: 4, DiskFreeBytes: 100 << 30},
		{TotalVCPU: 8, TotalMemoryMiB: 4096, AllocatedMemoryMiB: 4096, DiskFreeBytes: 100 << 30},
		{TotalVCPU: 8, TotalMemoryMiB: 8192, DiskFreeBytes: 25 << 30, CommittedDiskBytes: 9 << 30},
	} {
		h := fixture(t)
		h.start(t)
		waitFor(t, h.ready)
		h.capacity.Store(pressure)
		h.load().notify()
		waitFor(t, func() bool { return h.destroyed.Load() == 1 })
		if h.ready() || h.boots.Load() != 1 {
			t.Fatal("retained or refilled under pressure")
		}
	}
}
func TestCloseCancelsAndJoinsReplenishment(t *testing.T) {
	h := fixture(t)
	entered := make(chan struct{})
	h.backend.Boot = func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
		close(entered)
		<-ctx.Done()
		return protocol.RuntimeState{}, ctx.Err()
	}
	h.start(t)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("boot did not begin")
	}
	if err := h.Close(); err != nil || h.destroyed.Load() != 1 {
		t.Fatal("incomplete shutdown")
	}
}
func TestYieldAndCapacity(t *testing.T) {
	h := fixture(t)
	h.start(t)
	waitFor(t, h.ready)
	s := h.target()
	s.Resources.VCPU = 6
	resume, err := h.Yield(t.Context(), s)
	if err != nil || h.ready() || h.destroyed.Load() != 1 {
		t.Fatal("foreground capacity not released")
	}
	resume()
	waitFor(t, h.ready)
}

func TestForegroundInterruptsPendingBoot(t *testing.T) {
	h := fixture(t)
	entered := make(chan struct{}, 1)
	h.backend.Boot = func(ctx context.Context, _ protocol.Sandbox) (protocol.RuntimeState, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return protocol.RuntimeState{}, ctx.Err()
	}
	h.start(t)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no boot")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	resume, err := h.Yield(ctx, h.target())
	if err != nil {
		t.Fatal(err)
	}
	if h.destroyed.Load() != 1 || h.Status().Buckets[0].Warming != 0 {
		t.Fatal("foreground did not preempt replenishment")
	}
	resume()
}

func TestFirecrackerIdleDiskFloor(t *testing.T) {
	const gib = int64(1 << 30)
	h := fixture(t)
	h.backend.Runtime = "linux-firecracker"
	h.start(t)
	waitFor(t, h.ready)
	c := h.capacity.Load().(protocol.NodeCapacity)
	c.CommittedDiskBytes, c.ManagedDiskBytes, c.ReservedDiskBytes = 4*gib, gib, gib
	c.DiskFreeBytes = (int64(h.backend.Limits.MinFreeDiskGiB)+5)*gib + 4*gib
	if !h.backend.fits(c, protocol.Resources{}) || h.backend.fits(c, resources(h.spec)) {
		t.Fatal("incorrect boundary at the host free disk floor")
	}
	c.DiskFreeBytes--
	h.capacity.Store(c)
	h.load().notify()
	waitFor(t, func() bool { return h.destroyed.Load() == 1 })
	// Repeat the maintenance pass with pressure throughout the entire gap.
	for i := int64(1); i < 5; i++ {
		c.DiskFreeBytes = (int64(h.backend.Limits.MinFreeDiskGiB)+i)*gib + 4*gib
		h.capacity.Store(c)
		h.load().refill()
		if h.ready() || h.boots.Load() != 1 || h.destroyed.Load() != 1 {
			t.Fatalf("pool churn with %d GiB above minimum", i)
		}
	}
}

func TestCloseJoinsWorkspacePreflight(t *testing.T) {
	h := fixture(t)
	entered := make(chan struct{})
	h.backend.WorkspaceExists = func(ctx context.Context, _ string) (bool, error) {
		close(entered)
		<-ctx.Done()
		return false, ctx.Err()
	}
	h.start(t)
	waitFor(t, h.ready)
	done := make(chan error, 1)
	s := h.target()
	go func() {
		_, _, err := h.Claim(t.Context(), s)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("workspace check did not start")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) || h.claims.Load() != 0 || h.destroyed.Load() != 1 {
		t.Fatal("unjoined preflight", err)
	}
}

func TestTunnelEligible(t *testing.T) {
	b := fixture(t).target()
	b.NetworkPolicy = &protocol.NetworkPolicy{EgressMode: protocol.EgressModeCreator, EgressNodeID: "creator", ProxyPublicWeb: true}
	if !Eligible(b) {
		t.Fatal("creator must retain offline hardware")
	}
	b.NetworkPolicy.EgressMode = protocol.EgressModeRelay
	b.NetworkPolicy.EgressProfileID = "egp-sample"
	if !Eligible(b) {
		t.Fatal("relay must retain offline hardware")
	}
	b.Runtime = "linux-firecracker"
	b.Project = "stage"
	b.NetworkPolicy.Locality = &protocol.LocalityProfile{ID: "locked", Project: b.Project, Version: 1, Country: "MY", EgressProfileID: b.NetworkPolicy.EgressProfileID, EgressNodeID: b.NetworkPolicy.EgressNodeID, Timezone: "Asia/Kuala_Lumpur", Locale: "ms_MY.UTF-8", IPv6Deny: true, DNSMode: "remote-doh"}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	if Eligible(b) {
		t.Fatal("locality requires cold boot")
	}
}

func TestPauseWaitsForBuilderAndClaimWithoutDiscard(t *testing.T) {
	h := fixture(t)
	build, claim := h.backend.Boot, h.backend.Claim
	entered, finish := make(chan struct{}), make(chan struct{})
	claimed, release := make(chan struct{}), make(chan struct{})
	h.backend.Boot = func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
		if h.boots.Load() == 0 {
			close(entered)
			select {
			case <-ctx.Done():
				return protocol.RuntimeState{}, ctx.Err()
			case <-finish:
			}
		}
		return build(ctx, s)
	}
	h.backend.Claim = func(ctx context.Context, v VM, s protocol.Sandbox) (protocol.RuntimeState, error) {
		close(claimed)
		select {
		case <-release:
		case <-ctx.Done():
			return protocol.RuntimeState{}, ctx.Err()
		}
		return claim(ctx, v, s)
	}
	h.start(t)
	<-entered
	settled, resume := h.Pause()
	if settled() {
		t.Fatal("builder missing")
	}
	close(finish)
	waitFor(t, settled)
	if !h.ready() || h.destroyed.Load() != 0 {
		t.Fatal("drain discarded a warm VM")
	}
	if _, ok, _ := h.Claim(t.Context(), h.target()); ok {
		t.Fatal("new claim crossed pause")
	}
	resume()
	resume()
	done := make(chan bool)
	go func() { _, ok, _ := h.Claim(t.Context(), h.target()); done <- ok }()
	<-claimed
	settled, resume = h.Pause()
	if settled() {
		t.Fatal("claim missing")
	}
	close(release)
	if !<-done {
		t.Fatal("claim interrupted")
	}
	waitFor(t, settled)
	before := h.boots.Load()
	resume()
	waitFor(t, h.ready)
	if h.boots.Load() < before || h.destroyed.Load() != 0 {
		t.Fatal("pool did not recover")
	}
}

func TestPauseAndDrainRetiresOnlyUnclaimedInventory(t *testing.T) {
	h := fixture(t)
	h.spec.Target = 2
	claim, destroy := h.backend.Claim, h.backend.Destroy
	entered, release := make(chan struct{}), make(chan struct{})
	h.backend.Claim = func(ctx context.Context, vm VM, b protocol.Sandbox) (protocol.RuntimeState, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return protocol.RuntimeState{}, ctx.Err()
		}
		return claim(ctx, vm, b)
	}
	h.backend.Destroy = func(ctx context.Context, b protocol.Sandbox) error {
		if _, ok := h.ids.Load(b.ID); ok {
			t.Error("attempted to destroy claimed VM")
		}
		return destroy(ctx, b)
	}
	h.start(t)
	waitFor(t, func() bool { return h.Status().Buckets[0].Ready == 2 })
	done := make(chan bool, 1)
	go func() { _, ok, _ := h.Claim(t.Context(), h.target()); done <- ok }()
	<-entered
	settled, resume := h.PauseAndDrain()
	if settled() || h.destroyed.Load() != 0 {
		t.Fatal("ignored active claim")
	}
	if _, ok, _ := h.Claim(t.Context(), h.target()); ok {
		t.Fatal("new claim during drain")
	}
	close(release)
	if !<-done {
		t.Fatal("original claim interrupted")
	}
	waitFor(t, settled)
	if h.Status().Buckets[0].Ready != 0 || h.destroyed.Load() < 1 || h.claims.Load() != 1 {
		t.Fatal("incorrect inventory")
	}
	resume()
	resume()
	p := h.load()
	p.mu.Lock()
	holds := p.holds
	p.mu.Unlock()
	if holds != 0 {
		t.Fatal("pause leaked")
	}
	waitFor(t, func() bool { return h.Status().Buckets[0].Ready == 2 })
}

func TestPauseAndDrainWaitsForBlankBuild(t *testing.T) {
	h := fixture(t)
	boot := h.backend.Boot
	entered, release := make(chan struct{}), make(chan struct{})
	h.backend.Boot = func(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, error) {
		if h.boots.Load() == 0 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return protocol.RuntimeState{}, ctx.Err()
			}
		}
		return boot(ctx, s)
	}
	h.start(t)
	<-entered
	settled, resume := h.PauseAndDrain()
	if settled() {
		t.Fatal("builder not tracked")
	}
	close(release)
	waitFor(t, settled)
	if h.destroyed.Load() != 1 || h.boots.Load() != 1 || h.ready() {
		t.Fatal("warm inventory not drained")
	}
	resume()
	waitFor(t, h.ready)
}
