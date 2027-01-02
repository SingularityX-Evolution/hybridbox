// Package warmpool owns unassigned machines only. A machine has exactly
// one consumer, either a claim or teardown. There is no release operation.
package warmpool

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type VM struct {
	Blank  protocol.Sandbox
	BootID string
}

type Backend struct {
	Runtime  string
	Limits   protocol.NodeLimits
	Recover  func(context.Context) error
	Capacity func(context.Context) (protocol.NodeCapacity, error)
	Boot     func(context.Context, protocol.Sandbox) (protocol.RuntimeState, error)
	// WorkspaceExists runs before detaching a blank. Backends still check
	// ownership again under their mutation lock when publishing the claim.
	WorkspaceExists func(context.Context, string) (bool, error)
	Claim           func(context.Context, VM, protocol.Sandbox) (protocol.RuntimeState, error)
	Destroy         func(context.Context, protocol.Sandbox) error
}

type bucket struct {
	spec    protocol.WarmPoolBucket
	env     protocol.Environment
	ready   []VM
	warming int
}

type pool struct {
	Backend
	ctx                   context.Context
	cancel                context.CancelFunc
	wake                  chan struct{}
	done                  chan struct{}
	mu                    sync.Mutex
	buckets               []*bucket
	paused                int
	holds, active, drains int
	interrupt             context.CancelFunc
	filling               chan struct{}
	claims                sync.WaitGroup
	pending               []protocol.Sandbox
	err                   error
}

// Manager's zero value is an unconfigured, empty pool.
type Manager struct {
	config  sync.Mutex
	mu      sync.RWMutex
	current *pool
}

func (m *Manager) load() *pool { m.mu.RLock(); defer m.mu.RUnlock(); return m.current }
func (m *Manager) stop() error {
	m.mu.Lock()
	p := m.current
	m.current = nil
	m.mu.Unlock()
	if p == nil {
		return nil
	}
	p.cancel()
	<-p.done
	return p.err
}
func (m *Manager) Close() error { m.config.Lock(); defer m.config.Unlock(); return m.stop() }

func (m *Manager) Configure(ctx context.Context, specs []protocol.WarmPoolBucket, recipes map[string]protocol.Environment, b Backend) error {
	m.config.Lock()
	defer m.config.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if b.Limits.Validate() != nil || b.Capacity == nil || b.Boot == nil || b.Claim == nil || b.Destroy == nil || len(specs) > 1024 {
		return errors.New("invalid warm pool backend or limits")
	}
	seen := map[protocol.WarmPoolBucket]bool{}
	p := &pool{Backend: b, wake: make(chan struct{}, 1), done: make(chan struct{})}
	for _, s := range specs {
		key := s
		key.Target = 0
		env := recipes[s.Environment]
		res := resources(s)
		if seen[key] || s.Validate() != nil || s.Target > 1024 || env.ID != s.Environment || env.Arch != runtime.GOARCH || res.Sizing().Validate(b.Runtime) != nil || !b.Limits.VMLimits.Allows(res) || s.DiskGiB > b.Limits.MaxDiskGiB || s.VCPU > b.Limits.MaxVCPU || s.MemoryMiB > b.Limits.MaxMemoryMiB {
			return errors.New("unsupported or duplicate warm pool specification")
		}
		seen[key] = true
		p.buckets = append(p.buckets, &bucket{spec: s, env: env})
	}
	if err := m.stop(); err != nil {
		return err
	}
	if b.Recover != nil {
		if err := b.Recover(ctx); err != nil {
			return err
		}
	}
	if len(specs) == 0 {
		return nil
	}
	p.ctx, p.cancel = context.WithCancel(ctx)
	m.mu.Lock()
	m.current = p
	m.mu.Unlock()
	go p.loop()
	return nil
}

func resources(s protocol.WarmPoolBucket) protocol.Resources {
	return protocol.Resources{VCPU: s.VCPU, MemoryMiB: s.MemoryMiB, DiskGiB: s.DiskGiB}
}

func Blank(kind string, env protocol.Environment, resources protocol.Resources) protocol.Sandbox {
	id := protocol.NewID("warm")
	return protocol.Sandbox{ID: id, Name: id, NodeID: "local", WorkDiskID: id, Runtime: kind, Environment: env, Resources: resources}
}

// Only plain, fresh workspaces may inherit the offline hardware configuration.
// Host shares, forwarded devices and routed NICs require a separate cold boot.
func Eligible(s protocol.Sandbox) bool {
	n := s.NetworkPolicy
	if s.WorkDiskPolicy != "" || s.Toolchains || s.HasLocality() {
		return false
	}
	return s.Validate() == nil && s.Resources.GPU == nil && !s.TrustedLab && !s.AccessRevoked && len(s.Mounts) == 0 && s.Generation <= 1 && s.BootID == "" && (n == nil || (!n.AllowPublicInternet && len(n.L4Allowlist) == 0 && len(n.VsockForwards) == 0 && !n.PreferVsock))
}

func (m *Manager) Status() protocol.WarmPoolStatus {
	out := protocol.WarmPoolStatus{Buckets: []protocol.WarmPoolBucketStatus{}}
	p := m.load()
	if p == nil {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.buckets {
		out.Buckets = append(out.Buckets, protocol.WarmPoolBucketStatus{WarmPoolBucket: b.spec, Ready: len(b.ready), Warming: b.warming})
	}
	return out
}
func (p *pool) notify() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *pool) beginClaim(s protocol.Sandbox) *bucket {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || p.holds > 0 || s.Runtime != p.Runtime {
		return nil
	}
	for _, b := range p.buckets {
		if b.env == s.Environment && resources(b.spec) == s.Resources && len(b.ready) > 0 {
			p.active++
			p.claims.Add(1)
			return b
		}
	}
	return nil
}

func (p *pool) take(b *bucket) (VM, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || len(b.ready) == 0 {
		return VM{}, false
	}
	vm := b.ready[0]
	b.ready = b.ready[1:]
	return vm, true
}

func (m *Manager) Claim(ctx context.Context, s protocol.Sandbox) (protocol.RuntimeState, bool, error) {
	p := m.load()
	if p == nil || !Eligible(s) {
		return protocol.RuntimeState{}, false, nil
	}
	b := p.beginClaim(s)
	if b == nil {
		return protocol.RuntimeState{}, false, nil
	}
	defer p.endWork()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(p.ctx, cancel)()
	if p.WorkspaceExists != nil {
		if exists, err := p.WorkspaceExists(ctx, s.WorkDiskID); err != nil || exists {
			return protocol.RuntimeState{}, false, err
		}
	}
	vm, ok := p.take(b)
	if !ok {
		return protocol.RuntimeState{}, false, nil
	}
	defer p.notify()
	state, err := p.Backend.Claim(ctx, vm, s)
	if err == nil && (!state.Ready || state.ID != s.ID || state.State != "running" || state.BootID != vm.BootID) {
		err = errors.New("warm claim did not confirm machine identity")
	}
	if err != nil {
		return protocol.RuntimeState{}, false, errors.Join(err, p.discard(vm.Blank))
	}
	return state, true, nil
}

func (p *pool) discard(s protocol.Sandbox) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := p.Destroy(ctx, s); err != nil {
		p.mu.Lock()
		p.pending = append(p.pending, s)
		p.mu.Unlock()
		return err
	}
	return nil
}

// Ownership transfers to cleanup under the same lock as take(). A
// published claim has already been detached and can never be returned here.
func (p *pool) detachLocked() []protocol.Sandbox {
	doomed := p.pending
	p.pending = nil
	for _, b := range p.buckets {
		for _, vm := range b.ready {
			doomed = append(doomed, vm.Blank)
		}
		b.ready = nil
	}
	return doomed
}

func (p *pool) drain() error {
	p.mu.Lock()
	doomed := p.detachLocked()
	p.mu.Unlock()
	return p.discardAll(doomed)
}

func (p *pool) discardAll(doomed []protocol.Sandbox) error {
	var err error
	for _, s := range doomed {
		err = errors.Join(err, p.discard(s))
	}
	return err
}

// Yield prevents replenishment while foreground admission is in progress.
// An incompatible request can always reclaim the entire idle inventory.
func (m *Manager) Yield(ctx context.Context, s protocol.Sandbox) (func(), error) {
	p := m.load()
	if p == nil {
		return func() {}, nil
	}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return func() {}, nil
	}
	p.paused++
	inflight := p.filling
	if p.interrupt != nil {
		p.interrupt()
	}
	p.active++
	p.claims.Add(1)
	p.mu.Unlock()
	resume := func() { p.mu.Lock(); p.paused--; p.mu.Unlock(); p.endWork(); p.notify() }
	if inflight != nil {
		select {
		case <-inflight:
		case <-ctx.Done():
			resume()
			return nil, ctx.Err()
		}
	}
	c, err := p.Capacity(ctx)
	if err != nil || !p.fits(c, s.Resources) {
		if err = p.drain(); err != nil {
			resume()
			return nil, err
		}
	}
	return resume, nil
}

func (b Backend) fits(c protocol.NodeCapacity, r protocol.Resources) bool {
	l := b.Limits
	const gib = int64(1 << 30)
	if r.DiskGiB < 0 || r.DiskGiB > l.MaxDiskGiB {
		return false
	}
	// Firecracker always reserves five free GiB, even for an idle pool.
	// Its per-machine delta is one GiB. VZ reserves a five GiB system disk.
	floor, root := int64(1), int64(5)
	if b.Runtime == "linux-firecracker" {
		floor, root = 5, 1
	}
	disk := int64(r.DiskGiB) * gib
	extra := 0
	if r.VCPU > 0 {
		disk += root * gib
		extra = 1
	}
	return c.RunningVMs+c.ReservedVMs+extra <= l.MaxVMs &&
		c.AllocatedVCPU+c.ReservedVCPU+r.VCPU <= min(l.MaxVCPU, c.TotalVCPU-1) &&
		c.AllocatedMemoryMiB+c.ReservedMemoryMiB+r.MemoryMiB <= min(l.MaxMemoryMiB, c.TotalMemoryMiB-512) &&
		max(c.ManagedDiskBytes, c.CommittedDiskBytes)+c.ReservedDiskBytes+disk <= int64(l.MaxDiskGiB)*gib &&
		c.DiskFreeBytes-max(0, c.CommittedDiskBytes-c.ManagedDiskBytes)-c.ReservedDiskBytes-disk >= (int64(l.MinFreeDiskGiB)+floor)*gib
}

func (p *pool) loop() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	defer close(p.done)
	p.notify()
	for {
		select {
		case <-p.ctx.Done():
			// Synchronize with beginClaim before waiting for checks and claims.
			p.mu.Lock()
			p.mu.Unlock()
			p.claims.Wait()
			p.err = p.drain()
			if p.err != nil {
				p.err = p.drain()
			}
			return
		case <-tick.C:
		case <-p.wake:
		}
		if p.ctx.Err() != nil {
			continue
		}
		p.refill()
	}
}

func (p *pool) refill() {
	p.mu.Lock()
	if p.holds > 0 {
		// Run destruction only on the pool loop, never on the agent's sync
		// path. Existing claims retain priority until their callbacks return.
		if p.drains == 0 || p.active != 0 {
			p.mu.Unlock()
			return
		}
		doomed := p.detachLocked()
		if len(doomed) == 0 {
			p.mu.Unlock()
			return
		}
		p.active++
		p.mu.Unlock()
		_ = p.discardAll(doomed) // failures stay pending for a later tick
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
		return
	}
	p.active++
	defer func() { p.mu.Lock(); p.active--; p.mu.Unlock() }()
	pending := p.pending
	p.pending = nil
	p.mu.Unlock()
	for _, s := range pending {
		_ = p.discard(s)
	}
	for _, b := range p.buckets {
		if p.ctx.Err() != nil {
			return
		}
		c, err := p.Capacity(p.ctx)
		if err != nil {
			return
		}
		if !p.fits(c, protocol.Resources{}) {
			_ = p.drain()
			return
		}
		p.mu.Lock()
		if p.holds > 0 || p.paused > 0 || len(p.pending) > 0 || len(b.ready) >= b.spec.Target || !p.fits(c, resources(b.spec)) {
			p.mu.Unlock()
			continue
		}
		b.warming++
		ctx, cancel := context.WithTimeout(p.ctx, 10*time.Minute)
		p.interrupt = cancel
		p.filling = make(chan struct{})
		p.mu.Unlock()
		s := Blank(p.Runtime, b.env, resources(b.spec))
		state, err := p.Boot(ctx, s)
		cancel()
		p.mu.Lock()
		b.warming--
		keep := err == nil && state.ID == s.ID && state.State == "running" && state.Ready && state.BootID != "" && p.ctx.Err() == nil && p.paused == 0
		if keep {
			b.ready = append(b.ready, VM{s, state.BootID})
		}
		p.mu.Unlock()
		if !keep {
			_ = p.discard(s)
		} else {
			p.notify()
		}
		p.mu.Lock()
		close(p.filling)
		p.filling = nil
		p.interrupt = nil
		p.mu.Unlock()
	}
}

// Pause stops replenishment and new claims without cancelling builders or
// discarding inventory. The caller can keep renewing its lease while waiting.
func (m *Manager) Pause() (settled func() bool, resume func()) {
	return m.pause(false)
}

// PauseAndDrain waits for work already in progress and retires only
// unassigned inventory. Resume is safe during cleanup and is idempotent.
func (m *Manager) PauseAndDrain() (settled func() bool, resume func()) {
	return m.pause(true)
}

func (m *Manager) pause(drain bool) (settled func() bool, resume func()) {
	p := m.load()
	if p == nil {
		return func() bool { return true }, func() {}
	}
	p.mu.Lock()
	p.holds++
	if drain {
		p.drains++
		p.notify()
	}
	p.mu.Unlock()
	return func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			if drain {
				for _, b := range p.buckets {
					if len(b.ready) != 0 {
						return false
					}
				}
			}
			return p.active == 0 && len(p.pending) == 0 && p.ctx.Err() == nil
		}, sync.OnceFunc(func() {
			p.mu.Lock()
			p.holds--
			if drain {
				p.drains--
			}
			p.mu.Unlock()
			p.notify()
		})
}
func (p *pool) endWork() {
	p.mu.Lock()
	p.active--
	if p.drains > 0 {
		p.notify()
	}
	p.mu.Unlock()
	p.claims.Done()
}
