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

func (a *agent) eventsPath(after uint64, timeoutMS int) string {
	base := a.leasePath("/v1/nodes/self/events")
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return fmt.Sprintf("%s%safter=%d&timeout_ms=%d", base, sep, after, timeoutMS)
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
	var seq uint64
	backoff := 200 * time.Millisecond
	disconnected := false
	timeoutMS := a.eventsTimeoutMS
	if timeoutMS < 50 || timeoutMS > 25000 {
		timeoutMS = 20000
	}
	reqTimeout := time.Duration(timeoutMS)*time.Millisecond + 5*time.Second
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
		var ev protocol.NodeEvents
		err := a.control.Do(reqCtx, "GET", a.eventsPath(seq, timeoutMS), nil, &ev, "")
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var api *client.Error
			if errors.As(err, &api) && (api.Status == http.StatusNotFound || api.Status == http.StatusForbidden) {
				// Either an older control plane (returns 403/404 for unknown node
				// endpoints) or this node was revoked. Pause event polling until
				// Desired confirms SupportsRevocationEvents again and wake syncNow
				// so genuine revocations are enforced immediately.
				a.setRevocationEventsSupported(false)
				disconnected = true
				triggerSync(syncNow)
				continue
			}
			disconnected = true
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff = min(time.Second, backoff*2)
			continue
		}
		backoff = 200 * time.Millisecond
		if ev.StopStreams {
			// Node revoked or lease rotated while waiting: fail closed immediately
			// and wake syncNow to observe the authoritative 403/409 from control.
			a.mu.Lock()
			a.refreshed = time.Time{}
			a.desired.SupportsRevocationEvents = false
			a.mu.Unlock()
			if a.transport != nil {
				a.transport.CloseActiveStreams()
			}
			if a.sshPool != nil {
				a.sshPool.EvictAll()
			}
			disconnected = true
			triggerSync(syncNow)
			continue
		}
		// Apply received revocations BEFORE advancing cursor seq.
		applied := a.applyImmediateRevocations(ev.RevokedGrants, ev.RevokedLinks)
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
