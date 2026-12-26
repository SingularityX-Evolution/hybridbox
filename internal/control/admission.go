package control

import (
	lru "container/list"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// ValidateAdmissionLimits applies equally to CLI and embedded controllers.
func (cfg Config) ValidateAdmissionLimits() error {
	if cfg.MaxOpenRegistrations < 0 || cfg.MaxInflightSandboxCreates < 0 || cfg.MaxInflightSandboxCreatesPerUser < 0 {
		return errors.New("registration and sandbox create limits must be non-negative")
	}
	for _, v := range []struct {
		name  string
		rps   float64
		burst int
	}{
		{"registration", cfg.RegistrationRPS, cfg.RegistrationBurst},
		{"registration-subject", cfg.RegistrationSubjectRPS, cfg.RegistrationSubjectBurst},
		{"sandbox-create", cfg.SandboxCreateRPS, cfg.SandboxCreateBurst},
	} {
		if v.rps < 0 || math.IsNaN(v.rps) || math.IsInf(v.rps, 0) || v.burst < 0 {
			return fmt.Errorf("%s rate and burst must be finite and non-negative", v.name)
		}
		if v.rps == 0 && v.burst > 0 {
			return fmt.Errorf("%s-burst requires a positive %s-rps", v.name, v.name)
		}
	}
	return nil
}

// Keep spent tokens rather than the remaining balance so zero starts full.
// Work on a copy and commit only if every admission check passes.
type tokenBucket struct {
	at    time.Time
	spent float64
}

func (b tokenBucket) outstanding(now time.Time, rps float64) float64 {
	return max(0, b.spent-max(0, now.Sub(b.at).Seconds())*rps)
}

func (b tokenBucket) take(now time.Time, rps float64, burst int) (tokenBucket, int) {
	if rps == 0 {
		return b, 0
	}
	next := b.outstanding(now, rps) + 1
	if excess := next - float64(max(1, burst)); excess > 0 {
		seconds := math.Ceil(excess / rps)
		if seconds >= float64(math.MaxInt) {
			return b, math.MaxInt
		}
		return b, max(1, int(seconds))
	}
	return tokenBucket{at: now, spent: next}, 0
}

const maxRegistrationSubjects = 4096

func rateLimited(seconds int) error {
	return &apiError{status: 429, code: "rate_limited", msg: "request rate exceeded", retryAfter: seconds}
}

type subjectBucket struct {
	key    string
	bucket tokenBucket
}

type admissionState struct {
	mu                   sync.Mutex
	registration, create tokenBucket
	subjects             map[string]*lru.Element
	recent               lru.List
	inflight             int
	byUser               map[string]int
}

func (s *Server) admitRegistration(subject string) error {
	cfg := &s.cfg
	if cfg.RegistrationRPS == 0 && cfg.RegistrationSubjectRPS == 0 {
		return nil
	}
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	now := s.now()
	global, wait := a.registration.take(now, cfg.RegistrationRPS, cfg.RegistrationBurst)
	if rate := cfg.RegistrationSubjectRPS; rate > 0 {
		elem := a.subjects[subject]
		var b tokenBucket
		if elem != nil {
			a.recent.MoveToFront(elem)
			b = elem.Value.(subjectBucket).bucket
		}
		next, subjectWait := b.take(now, rate, cfg.RegistrationSubjectBurst)
		if delay := max(wait, subjectWait); delay > 0 {
			return rateLimited(delay)
		}
		// Evict only for an admitted subject. LRU keeps a busy subject's
		// debt across churn even when all 4096 buckets are still refilling.
		if elem == nil {
			if a.subjects == nil {
				a.subjects = make(map[string]*lru.Element)
			}
			if len(a.subjects) >= maxRegistrationSubjects {
				old := a.recent.Remove(a.recent.Back()).(subjectBucket)
				delete(a.subjects, old.key)
			}
			elem = a.recent.PushFront(nil)
			a.subjects[subject] = elem
		}
		elem.Value = subjectBucket{subject, next}
	} else if wait > 0 {
		return rateLimited(wait)
	}
	a.registration = global
	return nil
}

func (s *Server) admitCreate(subject string) error {
	cfg := &s.cfg
	if cfg.MaxInflightSandboxCreates == 0 && cfg.MaxInflightSandboxCreatesPerUser == 0 && cfg.SandboxCreateRPS == 0 {
		return nil
	}
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if (cfg.MaxInflightSandboxCreatesPerUser > 0 && a.byUser[subject] >= cfg.MaxInflightSandboxCreatesPerUser) ||
		(cfg.MaxInflightSandboxCreates > 0 && a.inflight >= cfg.MaxInflightSandboxCreates) {
		return &apiError{status: 429, code: "too_many_concurrent_creates", msg: "too many concurrent sandbox create requests", retryAfter: 1}
	}
	next, wait := a.create.take(s.now(), cfg.SandboxCreateRPS, cfg.SandboxCreateBurst)
	if wait > 0 {
		return rateLimited(wait)
	}
	a.create = next
	if cfg.MaxInflightSandboxCreates > 0 {
		a.inflight++
	}
	if cfg.MaxInflightSandboxCreatesPerUser > 0 {
		if a.byUser == nil {
			a.byUser = make(map[string]int)
		}
		a.byUser[subject]++
	}
	return nil
}

func (s *Server) releaseCreate(subject string) {
	if s.cfg.MaxInflightSandboxCreates == 0 && s.cfg.MaxInflightSandboxCreatesPerUser == 0 {
		return
	}
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.cfg.MaxInflightSandboxCreates > 0 {
		a.inflight--
	}
	if s.cfg.MaxInflightSandboxCreatesPerUser > 0 {
		a.byUser[subject]--
		if a.byUser[subject] == 0 {
			delete(a.byUser, subject)
		}
	}
}
