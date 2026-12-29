package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const (
	FallbackReasonNone         = ""
	FallbackReasonSTUNDisabled = "stun_disabled"
	FallbackReasonForceDERP    = "force_derp"
	FallbackReasonSTUNTimeout  = "stun_timeout"
	FallbackReasonSTUNFailed   = "stun_failed"
	FallbackReasonUDPBlocked   = "udp_blocked"
	FallbackReasonNATTraversal = "nat_traversal_pending"
	FallbackReasonPeerRelayed  = "peer_relayed"
	FallbackReasonPingTimeout  = "ping_timeout"
	FallbackReasonPingFailed   = "ping_failed"

	defaultSTUNProbeTimeout   = 2 * time.Second
	defaultPathPingTimeout    = 3 * time.Second
	defaultPeerActivityWindow = 3 * time.Minute
)

var (
	// ErrForceDERPOnlyUnsupported is returned fail-closed when a caller requests
	// ForceDERPOnly on tailcat@v0.7.0, which lacks a per-instance primitive to
	// disable local-candidate direct UDP connections.
	ErrForceDERPOnlyUnsupported = errors.New("force_derp_only is unsupported: tailcat@v0.7.0 lacks a per-instance primitive to disable direct local-candidate UDP")

	// Sanitized typed errors returned by ProbeSTUN; they never include IPv4/IPv6
	// literals, hostnames, ports, or raw socket error text.
	ErrSTUNDisabled   = errors.New(FallbackReasonSTUNDisabled)
	ErrSTUNTimeout    = errors.New(FallbackReasonSTUNTimeout)
	ErrSTUNUDPBlocked = errors.New(FallbackReasonUDPBlocked)
	ErrSTUNFailed     = errors.New(FallbackReasonSTUNFailed)

	tailcatAddrPattern     = regexp.MustCompile(`tailcat://[^\s"'<>]+`)
	nodeKeyPattern         = regexp.MustCompile(`nodekey:[0-9a-fA-F]+`)
	pskParamPattern        = regexp.MustCompile(`(?i)(psk|preshared[_-]?key)=[^\s&"'<>]+`)
	ipv4PortPattern        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	ipv6BracketPortPattern = regexp.MustCompile(`\[[0-9a-fA-F:]+(?:%[a-zA-Z0-9._-]+)?\](?::\d{1,5})?`)
	nonSpaceTokenPattern   = regexp.MustCompile(`[^\s"'<>]+`)
)

// IsAllowedFallbackReason reports whether reason is in the strict public
// fallback-reason allowlist.
func IsAllowedFallbackReason(reason string) bool {
	switch reason {
	case FallbackReasonNone,
		FallbackReasonSTUNDisabled,
		FallbackReasonForceDERP,
		FallbackReasonSTUNTimeout,
		FallbackReasonSTUNFailed,
		FallbackReasonUDPBlocked,
		FallbackReasonNATTraversal,
		FallbackReasonPeerRelayed,
		FallbackReasonPingTimeout,
		FallbackReasonPingFailed:
		return true
	default:
		return false
	}
}

// SanitizeFallbackReason enforces a strict allowlist of public short status
// codes so arbitrary strings, secrets, tailcat URIs, or peer addresses can
// never pass through TransportPathStatus.FallbackReason.
func SanitizeFallbackReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if IsAllowedFallbackReason(reason) {
		return reason
	}
	return FallbackReasonSTUNFailed
}

// RedactTransportDiagnostic removes tailcat URIs, PSK parameters, node keys,
// IPv4/IPv6 endpoints (including bare IPv6, zone-scoped IPv6 such as
// fe80::1%en0, and tokens with surrounding punctuation) from diagnostic text.
func RedactTransportDiagnostic(msg string) string {
	if msg == "" {
		return ""
	}
	msg = tailcatAddrPattern.ReplaceAllString(msg, "[redacted-tailcat-addr]")
	msg = pskParamPattern.ReplaceAllString(msg, "$1=[redacted]")
	msg = nodeKeyPattern.ReplaceAllString(msg, "nodekey:[redacted]")
	msg = ipv6BracketPortPattern.ReplaceAllString(msg, "[redacted-endpoint]")
	msg = nonSpaceTokenPattern.ReplaceAllStringFunc(msg, func(token string) string {
		if strings.Count(token, ":") < 2 {
			return token
		}
		prefix := ""
		rest := token
		if eq := strings.IndexByte(rest, '='); eq >= 0 {
			prefix = rest[:eq+1]
			rest = rest[eq+1:]
		}
		lead := 0
		for lead < len(rest) && strings.ContainsRune("([{", rune(rest[lead])) {
			lead++
		}
		trail := len(rest)
		for trail > lead && strings.ContainsRune(".,;)]}!?", rune(rest[trail-1])) {
			trail--
		}
		core := rest[lead:trail]
		if strings.Count(core, ":") < 2 {
			return token
		}
		if addr, err := netip.ParseAddr(core); err == nil && addr.Is6() {
			return prefix + rest[:lead] + "[redacted-endpoint]" + rest[trail:]
		}
		return token
	})
	msg = ipv4PortPattern.ReplaceAllString(msg, "[redacted-endpoint]")
	return msg
}

// CloneDERPRegion returns a deep copy of region. When disableSTUN is true,
// STUN-only nodes are dropped and STUNPort is forced to -1 on every node so
// traffic stays on authenticated DERP without mutating the caller's region.
func CloneDERPRegion(region *tailcfg.DERPRegion, disableSTUN bool) *tailcfg.DERPRegion {
	if region == nil {
		return nil
	}
	cloned := *region
	if len(region.Nodes) > 0 {
		nodes := make([]*tailcfg.DERPNode, 0, len(region.Nodes))
		for _, n := range region.Nodes {
			if n == nil {
				continue
			}
			if disableSTUN && n.STUNOnly {
				continue
			}
			nodeCopy := *n
			if disableSTUN {
				nodeCopy.STUNPort = -1
			}
			nodes = append(nodes, &nodeCopy)
		}
		cloned.Nodes = nodes
	}
	return &cloned
}

// RegionSTUNEnabled reports whether any node in region advertises STUN.
func RegionSTUNEnabled(region *tailcfg.DERPRegion) bool {
	if region == nil {
		return false
	}
	for _, n := range region.Nodes {
		if n != nil && n.STUNPort >= 0 {
			return true
		}
	}
	return false
}

// RegionIDOf returns a non-negative DERP region ID from region.
func RegionIDOf(region *tailcfg.DERPRegion) int {
	if region == nil || region.RegionID < 0 {
		return 0
	}
	return int(region.RegionID)
}

// StripAddressSTUN rewrites any embedded DERP regions inside a tailcat address
// to disable STUN (STUNPort: -1) for explicit STUN-disabled mode.
func StripAddressSTUN(address string) (string, error) {
	ci, err := tailcat.ParseAddr(tailcat.Addr(address))
	if err != nil {
		return "", errors.New("invalid transport address")
	}
	if len(ci.Region) == 0 {
		return "", errors.New("transport address has no embedded relay region to disable STUN")
	}
	regions := make([]*tailcfg.DERPRegion, 0, len(ci.Region))
	for _, reg := range ci.Region {
		regions = append(regions, CloneDERPRegion(reg, true))
	}
	ci.Region = regions
	return string(ci.Addr()), nil
}

func addressRegionMeta(address string) (stunEnabled bool, regionID int, embedded bool) {
	if address == "" {
		return false, 0, false
	}
	ci, err := tailcat.ParseAddr(tailcat.Addr(address))
	if err != nil {
		return false, 0, false
	}
	if len(ci.Region) > 0 && ci.Region[0] != nil {
		return RegionSTUNEnabled(ci.Region[0]), RegionIDOf(ci.Region[0]), true
	}
	if ci.RegionID > 0 {
		return true, int(ci.RegionID), false
	}
	return false, 0, false
}

type peerTrafficSample struct {
	rxBytes int64
	txBytes int64
	at      time.Time
}

// PathObserver tracks sanitized transport path state (P2P direct vs DERP relay)
// and fallback reasons based strictly on fresh observed runtime evidence,
// without ever retaining peer addresses, PSKs, or secrets.
type PathObserver struct {
	mu                 sync.Mutex
	stunEnabled        bool
	forceDERP          bool
	derpRegionID       int
	lastFallbackReason string
	status             protocol.TransportPathStatus
	lastPath           protocol.TransportPathKind
	lastHome           int
	lastSTUNSuccessRTT int64
	lastSTUNSuccessAt  time.Time
	lastSTUNProbeOK    bool
	peerTraffic        map[key.NodePublic]peerTrafficSample
	activityWindow     time.Duration
	now                func() time.Time
}

func NewPathObserver(stunEnabled bool, derpRegionID int) *PathObserver {
	if derpRegionID < 0 {
		derpRegionID = 0
	}
	now := time.Now().UTC()
	reason := FallbackReasonNone
	if !stunEnabled {
		reason = FallbackReasonSTUNDisabled
	}
	return &PathObserver{
		stunEnabled:        stunEnabled,
		derpRegionID:       derpRegionID,
		lastFallbackReason: reason,
		peerTraffic:        make(map[key.NodePublic]peerTrafficSample),
		activityWindow:     defaultPeerActivityWindow,
		now:                time.Now,
		status: protocol.TransportPathStatus{
			Kind:           protocol.TransportPathUnknown,
			STUNEnabled:    stunEnabled,
			DERPRegionID:   derpRegionID,
			FallbackReason: reason,
			RTTMillis:      0,
			ObservedAt:     now,
		},
	}
}

// SetForceDERP records that the caller requested DERP-only STUN-disabled mode.
// It never fabricates a derp_relay observation when direct or unknown evidence
// is present.
func (o *PathObserver) SetForceDERP(force bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.forceDERP = force
	if force {
		o.stunEnabled = false
		o.lastFallbackReason = FallbackReasonForceDERP
		o.status.STUNEnabled = false
		if o.status.Kind != protocol.TransportPathP2PDirect {
			o.status.FallbackReason = FallbackReasonForceDERP
		}
	}
}

func (o *PathObserver) SetSTUNEnabled(enabled bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.forceDERP {
		enabled = false
	}
	o.stunEnabled = enabled
	o.status.STUNEnabled = enabled
	if !enabled {
		if o.forceDERP {
			o.lastFallbackReason = FallbackReasonForceDERP
		} else {
			o.lastFallbackReason = FallbackReasonSTUNDisabled
		}
		if o.status.Kind != protocol.TransportPathP2PDirect {
			o.status.FallbackReason = o.lastFallbackReason
		}
	} else if o.lastFallbackReason == FallbackReasonSTUNDisabled {
		o.lastFallbackReason = FallbackReasonNone
		if o.status.Kind != protocol.TransportPathDERPRelay {
			o.status.FallbackReason = FallbackReasonNone
		}
	}
}

func (o *PathObserver) SetDERPRegionID(regionID int) {
	if o == nil || regionID < 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.derpRegionID = regionID
	o.status.DERPRegionID = regionID
}

// LastSTUNProbe returns the latest successful STUN server probe RTT (ms) and
// timestamp, kept separate from direct peer path RTT and ObservedAt. If the
// latest STUN probe failed (or none succeeded), it returns (0, zero time).
func (o *PathObserver) LastSTUNProbe() (rttMillis int64, observedAt time.Time) {
	if o == nil {
		return 0, time.Time{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.lastSTUNProbeOK {
		return 0, time.Time{}
	}
	return o.lastSTUNSuccessRTT, o.lastSTUNSuccessAt
}

// RecordSTUNProbe updates STUN reachability state separately from direct path
// RTT/timestamp so STUN server probe results never pollute a direct peer
// observation's RTTMillis or ObservedAt, and failed probes never pair a stale
// RTT with a fresh timestamp.
func (o *PathObserver) RecordSTUNProbe(rtt time.Duration, err error) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now().UTC()
	if err == nil {
		o.lastSTUNProbeOK = true
		o.lastSTUNSuccessRTT = durationToMillis(rtt)
		o.lastSTUNSuccessAt = now
		if !o.forceDERP && o.stunEnabled {
			o.lastFallbackReason = FallbackReasonNone
			if o.status.Kind != protocol.TransportPathDERPRelay {
				o.status.FallbackReason = FallbackReasonNone
			}
		}
		return
	}
	o.lastSTUNProbeOK = false
	o.lastSTUNSuccessRTT = 0
	o.lastSTUNSuccessAt = time.Time{}
	reason := classifySTUNError(err)
	o.lastFallbackReason = reason
	if o.status.Kind != protocol.TransportPathP2PDirect {
		o.status.FallbackReason = reason
	}
}

// RecordDERPFallback explicitly records an observed active DERP relay path.
func (o *PathObserver) RecordDERPFallback(regionID int, reason string, rtt time.Duration) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if regionID > 0 {
		o.derpRegionID = regionID
	}
	r := SanitizeFallbackReason(reason)
	if r == "" {
		r = o.effectiveFallbackReasonLocked()
	}
	o.lastFallbackReason = r
	o.status = o.observeLocked(protocol.TransportPathStatus{
		HomeDERP:       o.status.HomeDERP,
		Kind:           protocol.TransportPathDERPRelay,
		STUNEnabled:    o.stunEnabled && !o.forceDERP,
		DERPRegionID:   o.derpRegionID,
		FallbackReason: r,
		RTTMillis:      durationToMillis(rtt),
		ObservedAt:     o.now().UTC(),
	})
}

func (o *PathObserver) peerRecentlyActiveLocked(k key.NodePublic, peer *ipnstate.PeerStatus, now time.Time) bool {
	if peer == nil {
		return false
	}
	window := o.activityWindow
	if window <= 0 {
		window = defaultPeerActivityWindow
	}
	prev, hadPrev := o.peerTraffic[k]
	cur := peerTrafficSample{rxBytes: peer.RxBytes, txBytes: peer.TxBytes, at: now}
	o.peerTraffic[k] = cur

	if hadPrev && !now.Before(prev.at) && now.Sub(prev.at) <= window && (cur.rxBytes > prev.rxBytes || cur.txBytes > prev.txBytes) {
		return true
	}
	if !peer.LastWrite.IsZero() && !now.Before(peer.LastWrite) && now.Sub(peer.LastWrite) <= window {
		return true
	}
	if !peer.LastHandshake.IsZero() && !now.Before(peer.LastHandshake) && now.Sub(peer.LastHandshake) <= window {
		return true
	}
	if !peer.LastSeen.IsZero() && !now.Before(peer.LastSeen) && now.Sub(peer.LastSeen) <= window {
		return true
	}
	return false
}

// ObserveIPNStatus extracts truthful, sanitized path classification from a
// tailcat WireGuard/magicsock status snapshot. Only peers with recent activity
// (live traffic increase or recent handshake/write/seen within the activity
// window) qualify as current path evidence; stale handshakes, historical
// cumulative byte counters, or bare Online flags return unknown.
func (o *PathObserver) ObserveIPNStatus(st *ipnstate.Status) protocol.TransportPathStatus {
	if o == nil {
		return protocol.TransportPathStatus{Kind: protocol.TransportPathUnknown, ObservedAt: time.Now().UTC()}
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	if st == nil {
		return o.sanitizeLocked(o.status)
	}

	now := o.now().UTC()
	hasDirect := false
	hasRelayedPeer := false
	seenKeys := make(map[key.NodePublic]struct{}, len(st.Peer))
	for k, peer := range st.Peer {
		if peer == nil {
			continue
		}
		seenKeys[k] = struct{}{}
		if !o.peerRecentlyActiveLocked(k, peer, now) {
			continue
		}
		if peer.CurAddr != "" {
			hasDirect = true
			continue
		}
		if peer.Relay != "" {
			hasRelayedPeer = true
		}
	}
	for k := range o.peerTraffic {
		if _, ok := seenKeys[k]; !ok {
			delete(o.peerTraffic, k)
		}
	}

	next := o.status
	next.STUNEnabled = o.stunEnabled && !o.forceDERP
	next.DERPRegionID = o.derpRegionID
	switch {
	case hasDirect:
		next.Kind = protocol.TransportPathP2PDirect
		next.FallbackReason = FallbackReasonNone
		next.ObservedAt = now
	case hasRelayedPeer:
		next.Kind = protocol.TransportPathDERPRelay
		next.FallbackReason = o.effectiveFallbackReasonLocked()
		next.ObservedAt = now
	default:
		next.Kind = protocol.TransportPathUnknown
		if !next.STUNEnabled {
			next.FallbackReason = o.effectiveFallbackReasonLocked()
		} else {
			next.FallbackReason = SanitizeFallbackReason(o.lastFallbackReason)
		}
		if o.status.Kind != protocol.TransportPathP2PDirect {
			next.ObservedAt = now
		}
	}
	o.status = o.observeLocked(next)
	return o.status
}

// ObservePingResult updates truthful, sanitized path classification and RTT
// from a tailcat disco ping result. Failed pings transition to unknown with a
// ping-specific reason and do not refresh a previous direct observation
// timestamp.
func (o *PathObserver) ObservePingResult(res *ipnstate.PingResult, err error) protocol.TransportPathStatus {
	if o == nil {
		return protocol.TransportPathStatus{Kind: protocol.TransportPathUnknown, ObservedAt: time.Now().UTC()}
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	prevKind := o.status.Kind
	next := o.status
	next.STUNEnabled = o.stunEnabled && !o.forceDERP
	next.DERPRegionID = o.derpRegionID

	if err != nil || res == nil || res.Err != "" {
		reason := classifyPingError(res, err)
		o.lastFallbackReason = reason
		next.Kind = protocol.TransportPathUnknown
		next.FallbackReason = reason
		if prevKind != protocol.TransportPathP2PDirect {
			next.ObservedAt = o.now().UTC()
		}
		o.status = o.observeLocked(next)
		return o.status
	}

	next.RTTMillis = latencySecondsToMillis(res.LatencySeconds)
	if res.DERPRegionID > 0 {
		o.derpRegionID = int(res.DERPRegionID)
		next.DERPRegionID = o.derpRegionID
	}
	switch {
	case res.Endpoint != "":
		next.Kind = protocol.TransportPathP2PDirect
		next.FallbackReason = FallbackReasonNone
		next.ObservedAt = o.now().UTC()
	case res.DERPRegionID > 0 || res.DERPRegionCode != "":
		next.Kind = protocol.TransportPathDERPRelay
		next.FallbackReason = o.effectiveFallbackReasonLocked()
		next.ObservedAt = o.now().UTC()
	default:
		next.Kind = protocol.TransportPathUnknown
		if prevKind != protocol.TransportPathP2PDirect {
			next.ObservedAt = o.now().UTC()
		}
	}
	o.status = o.observeLocked(next)
	return o.status
}

// Status returns the current sanitized TransportPathStatus snapshot.
func (o *PathObserver) Status() protocol.TransportPathStatus {
	if o == nil {
		return protocol.TransportPathStatus{Kind: protocol.TransportPathUnknown, ObservedAt: time.Now().UTC()}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sanitizeLocked(o.status)
}

func (o *PathObserver) effectiveFallbackReasonLocked() string {
	if o.forceDERP {
		return FallbackReasonForceDERP
	}
	if !o.stunEnabled {
		return FallbackReasonSTUNDisabled
	}
	if r := SanitizeFallbackReason(o.lastFallbackReason); r != "" {
		return r
	}
	return FallbackReasonPeerRelayed
}

func (o *PathObserver) sanitizeLocked(st protocol.TransportPathStatus) protocol.TransportPathStatus {
	switch st.Kind {
	case protocol.TransportPathP2PDirect, protocol.TransportPathDERPRelay, protocol.TransportPathUnknown:
	default:
		st.Kind = protocol.TransportPathUnknown
	}
	if st.DERPRegionID < 0 {
		st.DERPRegionID = 0
	}
	if st.RTTMillis < 0 {
		st.RTTMillis = 0
	}
	if st.Kind == protocol.TransportPathP2PDirect {
		st.FallbackReason = FallbackReasonNone
	} else {
		st.FallbackReason = SanitizeFallbackReason(st.FallbackReason)
	}
	if st.ObservedAt.IsZero() {
		now := o.now
		if now == nil {
			now = time.Now
		}
		st.ObservedAt = now().UTC()
	}
	return st
}

// buildProbeSTUNRequest constructs a 48-byte RFC 5389 Tailscale STUN Binding
// Request (20B header + 12B SOFTWARE="tailnode" + 8B comprehension-optional
// padding + 8B CRC32 FINGERPRINT) so both IPv4 (32B) and IPv6 (44B) responses
// strictly satisfy dual-stack zero amplification (len(resp) <= len(req)).
func buildProbeSTUNRequest(txID stun.TxID) []byte {
	const (
		attrSoftware    uint16 = 0x8022
		attrPaddingOpt  uint16 = 0x8026
		attrFingerprint uint16 = 0x8028
	)
	const software = "tailnode"
	const padLen = 4
	attrsLen := (4 + len(software)) + (4 + padLen) + 8
	b := make([]byte, 0, stunHeaderLen+attrsLen)
	b = append(b, 0x00, 0x01)
	b = binary.BigEndian.AppendUint16(b, uint16(attrsLen))
	b = binary.BigEndian.AppendUint32(b, stunMagicCookie)
	b = append(b, txID[:]...)
	b = binary.BigEndian.AppendUint16(b, attrSoftware)
	b = binary.BigEndian.AppendUint16(b, uint16(len(software)))
	b = append(b, software...)
	b = binary.BigEndian.AppendUint16(b, attrPaddingOpt)
	b = binary.BigEndian.AppendUint16(b, padLen)
	b = append(b, 0, 0, 0, 0)
	fp := crc32.ChecksumIEEE(b) ^ 0x5354554e
	b = binary.BigEndian.AppendUint16(b, attrFingerprint)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = binary.BigEndian.AppendUint32(b, fp)
	return b
}

// ProbeSTUN sends a bounded 48-byte RFC 5389 Tailscale STUN Binding Request to
// addr and verifies the transaction ID and XOR-MAPPED-ADDRESS response. Errors
// are strictly mapped to sanitized typed sentinels with zero IPv4/IPv6 leakage.
func ProbeSTUN(ctx context.Context, addr string) (time.Duration, error) {
	if strings.TrimSpace(addr) == "" {
		return 0, ErrSTUNDisabled
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultSTUNProbeTimeout)
		defer cancel()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, stunSentinelError(err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	txID := stun.NewTxID()
	req := buildProbeSTUNRequest(txID)
	start := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, stunSentinelError(err)
	}
	var buf [maxSTUNRequestBytes]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return 0, stunSentinelError(err)
	}
	gotTxID, mapped, err := stun.ParseResponse(buf[:n])
	if err != nil || gotTxID != txID || !mapped.IsValid() {
		return 0, ErrSTUNFailed
	}
	return time.Since(start), nil
}

func stunSentinelError(err error) error {
	switch classifySTUNError(err) {
	case FallbackReasonSTUNTimeout:
		return ErrSTUNTimeout
	case FallbackReasonUDPBlocked:
		return ErrSTUNUDPBlocked
	default:
		return ErrSTUNFailed
	}
}

func classifySTUNError(err error) string {
	if err == nil {
		return FallbackReasonNone
	}
	if errors.Is(err, ErrSTUNDisabled) {
		return FallbackReasonSTUNDisabled
	}
	if errors.Is(err, ErrSTUNTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return FallbackReasonSTUNTimeout
	}
	if errors.Is(err, ErrSTUNUDPBlocked) {
		return FallbackReasonUDPBlocked
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return FallbackReasonSTUNTimeout
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "refused"),
		strings.Contains(lower, "unreachable"),
		strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "operation not permitted"),
		strings.Contains(lower, "blocked"):
		return FallbackReasonUDPBlocked
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline"):
		return FallbackReasonSTUNTimeout
	default:
		return FallbackReasonSTUNFailed
	}
}

func classifyPingError(res *ipnstate.PingResult, err error) string {
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return FallbackReasonPingTimeout
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return FallbackReasonPingTimeout
		}
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") {
			return FallbackReasonPingTimeout
		}
		return FallbackReasonPingFailed
	}
	if res != nil && res.Err != "" {
		lower := strings.ToLower(res.Err)
		if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") {
			return FallbackReasonPingTimeout
		}
	}
	return FallbackReasonPingFailed
}

func durationToMillis(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

func latencySecondsToMillis(sec float64) int64 {
	if sec <= 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		return 0
	}
	return int64(math.Round(sec * 1000))
}
