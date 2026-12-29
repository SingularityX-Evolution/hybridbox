package diag

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Link correlates the two ends of a verified, single-use egress grant.
// Only an opaque 63-bit digest of its random ID crosses the recorder API.
func Link(ctx context.Context, grantID string) {
	if !enabled || grantID == "" {
		return
	}
	sum := sha256.Sum256([]byte(grantID))
	Record(ctx, "grant_link", time.Time{}, nil, int64(binary.BigEndian.Uint64(sum[:])>>1))
}

const (
	failureSlots = 8 // per class: a normal peer FIN cannot evict a denial or timeout
	beforeEvents = 128
	afterEvents  = 16
)

type snapshot struct {
	Class   string
	Trigger event
	Events  []event
	after   int
}

func failureClass(e event, err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	switch e.Stage {
	case "compute_360ms", "creator_400ms", "stream_check", "admission", "grant_3s", "stale_check":
		return "authorization"
	case "validation", "rejected_pre_dispatch", "wait_ready":
		return "dispatch"
	case "wire_read":
		if errors.Is(err, io.EOF) {
			return "peer_eof"
		}
	case "local_read":
		if errors.Is(err, io.EOF) {
			return ""
		}
	case "dial", "tcp", "region_enter", "wait_ok", "connect_4s", "header_write", "target_dial", "proxy_handshake", "proxy_copy":
		return "setup"
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return ""
	}
	return "transport"
}

// Called under the ring lock. Copy the trigger and history in one critical
// section. Capture a bounded tail, preferring events of this stream over
// unrelated heartbeat traffic. Never rotate already frozen slots.
func freeze(e event, err error, h *history) {
	class := failureClass(e, err)
	slots := 0
	for i := range window.snapshots {
		f := &window.snapshots[i]
		if f.after > 0 && (f.Trigger.Flow == 0 || e.Flow == f.Trigger.Flow || f.after > afterEvents/2) {
			f.Events = append(f.Events, e)
			f.after--
		}
		if f.Class == class {
			slots++
			if e.Flow != 0 && f.Trigger.Flow == e.Flow && f.Trigger.Stage == e.Stage {
				slots = failureSlots
			}
		}
	}
	if class == "" || slots >= failureSlots {
		return
	}
	history := recent(beforeEvents)
	if e.Flow != 0 {
		// A long stream can outlive even a full rotation of the live ring.
		// Preserve its admission stages without retaining its context or body.
		var prefix []event
		if h != nil {
			for _, v := range h.admission {
				if v.ordinal < window.count-capacity {
					prefix = append(prefix, v)
				}
			}
		}
		for i := max(0, window.count-capacity); i < window.count-beforeEvents; i++ {
			if v := window.data[i%capacity]; v.Flow == e.Flow {
				prefix = append(prefix, v)
			}
		}
		history = append(prefix, history...)
	}
	window.snapshots = append(window.snapshots, snapshot{Class: class, Trigger: e, Events: history, after: afterEvents})
}
