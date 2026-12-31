package protocol

import (
	"errors"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
)

type LocalityProfile struct {
	ID              string `json:"id"`
	Project         string `json:"project"`
	Version         uint64 `json:"version"`
	Country         string `json:"country"`
	EgressProfileID string `json:"egress_profile_id"`
	EgressNodeID    string `json:"egress_node_id"`
	Timezone        string `json:"timezone"`
	Locale          string `json:"locale"`
	IPv6Deny        bool   `json:"ipv6_deny"`
	DNSMode         string `json:"dns_mode"`
}

var timezonePattern = regexp.MustCompile("^[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+$")
var localePattern = regexp.MustCompile("^[a-z]{2}_[A-Z]{2}[.]UTF-8$")

func (p LocalityProfile) Validate() error {
	if !ValidID(p.ID) || !ValidID(p.Project) || p.Version == 0 || !ValidID(p.EgressNodeID) || !ValidID(p.EgressProfileID) || !strings.HasPrefix(p.EgressProfileID, "egp-") || !p.IPv6Deny || p.DNSMode != "remote-doh" || !localePattern.MatchString(p.Locale) || p.Country != p.Locale[3:5] {
		return errors.New("invalid locality")
	}
	// Validate before looking up tzdata or using the name as a disk path.
	if len(p.Timezone) > 64 || !timezonePattern.MatchString(p.Timezone) || strings.HasPrefix(p.Timezone, "posix/") || strings.HasPrefix(p.Timezone, "right/") {
		return errors.New("invalid timezone")
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil {
		return errors.New("invalid timezone")
	}
	return nil
}
func (p LocalityProfile) Check(n *NetworkPolicy) error {
	if p.Validate() != nil || n == nil || n.EgressMode != EgressModeRelay || n.EgressProfileID != p.EgressProfileID || n.EgressNodeID != p.EgressNodeID || !n.ProxyPublicWeb || n.AllowPublicInternet || len(n.L4Allowlist) > 0 || n.PreferVsock || len(n.VsockForwards) > 0 {
		return errors.New("strict relay required")
	}
	return nil
}
