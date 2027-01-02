package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (a *agent) eventsPath(after, sshAfter uint64, timeoutMS int) string {
	base := a.leasePath("/v1/nodes/self/events")
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return fmt.Sprintf("%s%safter=%d&timeout_ms=%d&ssh_after=%d", base, sep, after, timeoutMS, sshAfter)
}

func (a *agent) revocationEventsSupported() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.desired.SupportsRevocationEvents
}

func (a *agent) setRevocationEventsSupported(v bool) {
	a.mu.Lock()
	a.desired.SupportsRevocationEvents = v
	a.mu.Unlock()
}

func (a *agent) notifyEventsWake() {
	if a.eventsWake != nil {
		select {
		case a.eventsWake <- struct{}{}:
		default:
		}
	}
}

func triggerSync(syncNow chan<- struct{}) {
	if syncNow != nil {
		select {
		case syncNow <- struct{}{}:
		default:
		}
	}
}

// watchRevocationEvents maintains a capability-gated mTLS long-poll to the
// control plane so grant/link revocations terminate active streams in well
// under 1s. When connected to an older control plane that does not advertise
// Desired.SupportsRevocationEvents, it remains idle (avoiding 403/404 traffic)
// and activates automatically in-process once an upgraded control plane
// advertises the capability.
func (a *agent) watchRevocationEvents(ctx context.Context, syncNow chan<- struct{}) {
	var seq, sshSeq uint64
	backoff := 200 * time.Millisecond
	mismatchBase := a.eventsMismatchBase
	if mismatchBase <= 0 {
		mismatchBase = time.Second
	}
	const maxMismatchBackoff = 30 * time.Second
	var mismatchDelay time.Duration
	disconnected := false
	timeoutMS := a.eventsTimeoutMS
	if timeoutMS < 50 || timeoutMS > 25000 {
		timeoutMS = 20000
	}
	reqTimeout := time.Duration(timeoutMS)*time.Millisecond + 5*time.Second
	sleepCtx := func(d time.Duration) bool {
		if d <= 0 {
			return ctx.Err() == nil
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if !a.revocationEventsSupported() {
			if a.eventsWake == nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-a.eventsWake:
				continue
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
		var ev struct {
			protocol.NodeEvents
			SSHSeq *uint64 `json:"ssh_seq,omitempty"`
		}
		err := a.control.Do(reqCtx, "GET", a.eventsPath(seq, sshSeq, timeoutMS), nil, &ev, "")
		cancel()
		if err != nil {
			a.cancelDrain()
			if ctx.Err() != nil {
				return
			}
			var api *client.Error
			if errors.As(err, &api) && api.Status == http.StatusConflict {
				// Explicit node lease conflict/expiry: fail closed immediately
				// and wake syncNow, then throttle to avoid spinning if control
				// keeps re-advertising before shutdown.
				a.applyStopStreams()
				disconnected = true
				triggerSync(syncNow)
				delay := mismatchBase
				if mismatchDelay > 0 {
					delay = mismatchDelay
				}
				mismatchDelay = min(maxMismatchBackoff, delay*2)
				if !sleepCtx(delay) {
					return
				}
				continue
			}
			if errors.As(err, &api) && (api.Status == http.StatusNotFound || api.Status == http.StatusForbidden) {
				// Either an older/misconfigured control route (returns 403/404)
				// or this node was revoked. Trigger an immediate sync only on
				// the first occurrence so genuine revocations take effect right
				// away, then exponentially throttle repeated capability/route
				// mismatches so a stuck proxy cannot create an unbounded loop.
				a.setRevocationEventsSupported(false)
				disconnected = true
				if mismatchDelay == 0 {
					triggerSync(syncNow)
					mismatchDelay = mismatchBase
				} else {
					wait := mismatchDelay
					mismatchDelay = min(maxMismatchBackoff, mismatchDelay*2)
					if !sleepCtx(wait) {
						return
					}
				}
				continue
			}
			disconnected = true
			if !sleepCtx(backoff) {
				return
			}
			backoff = min(time.Second, backoff*2)
			continue
		}
		backoff = 200 * time.Millisecond
		mismatchDelay = 0
		if ev.StopStreams {
			// Node revoked or lease rotated while waiting: increment invalidation
			// epoch, fail closed immediately, and wake syncNow to observe the
			// authoritative 403/409 from control.
			a.applyStopStreams()
			disconnected = true
			triggerSync(syncNow)
			continue
		}
		// Apply received revocations BEFORE advancing cursor seq.
		applied := a.applyImmediateRevocations(ev.RevokedGrants, ev.RevokedLinks)
		if len(ev.RevokedSandboxes) > 0 {
			a.invalidateLeases(ev.RevokedSandboxes)
			applied = true
		}
		if ev.SSHSeq != nil && *ev.SSHSeq != sshSeq {
			sshSeq = *ev.SSHSeq
			triggerSync(a.sshDirty)
		}
		restarted := ev.Seq < seq
		if restarted || ev.Seq > seq {
			seq = ev.Seq
		}
		if applied || restarted || disconnected {
			disconnected = false
			triggerSync(syncNow)
		}
	}
}

func (a *agent) applyImmediateRevocations(grants, links []string) bool {
	if len(grants) == 0 && len(links) == 0 {
		return false
	}
	a.mu.Lock()
	existing := make(map[string]struct{}, len(a.desired.RevokedGrants))
	for _, id := range a.desired.RevokedGrants {
		existing[id] = struct{}{}
	}
	for _, id := range grants {
		if _, ok := existing[id]; !ok {
			a.desired.RevokedGrants = append(a.desired.RevokedGrants, id)
			existing[id] = struct{}{}
		}
	}
	a.mu.Unlock()
	if a.transport != nil {
		for _, id := range grants {
			a.transport.Revoke(id)
		}
		for _, id := range links {
			a.transport.Revoke(id)
		}
	}
	return true
}
