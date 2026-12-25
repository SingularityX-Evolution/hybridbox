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

// watchRevocationEvents maintains a lightweight mTLS long-poll to the control
// plane so grant/link revocations terminate active streams in well under 1s.
// Against an older control plane (HTTP 404), it degrades cleanly to polling.
func (a *agent) watchRevocationEvents(ctx context.Context, syncNow chan<- struct{}) {
	var seq uint64
	backoff := 200 * time.Millisecond
	disconnected := false
	for {
		if ctx.Err() != nil {
			return
		}
		reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		var ev protocol.NodeEvents
		err := a.control.Do(reqCtx, "GET", a.eventsPath(seq, 20000), nil, &ev, "")
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var api *client.Error
			if errors.As(err, &api) && api.Status == http.StatusNotFound {
				// Older control plane without /v1/nodes/self/events: fall back to PollInterval.
				return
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
		if ev.Seq > seq {
			seq = ev.Seq
		}
		applied := a.applyImmediateRevocations(ev.RevokedGrants, ev.RevokedLinks)
		if applied || disconnected {
			disconnected = false
			if syncNow != nil {
				select {
				case syncNow <- struct{}{}:
				default:
				}
			}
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
