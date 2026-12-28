package component

import (
	"testing"
	"time"
)

func TestReleaseIdentity(t *testing.T) {
	for _, v := range []string{"", "dev", "dirty", "wp1a-v2", "v1", "v1.2", "v1.2.03", "v1.2.3-dirty", "v1.2.3-15-gabc123", "v1.2.3+abc", "v1.2.3\n"} {
		if Version(v) != Unknown {
			t.Errorf("accepted %q", v)
		}
	}
	for _, v := range []string{"v0.3.0", "v1.2.3-rc.1"} {
		if Version(v) != v {
			t.Fatal(v)
		}
	}
	d := PinExecutable()
	if !ValidDigest(d()) || d() != d() {
		t.Fatal("unstable executable digest")
	}
}

func TestLocalUpdateModes(t *testing.T) {
	for _, tc := range []struct {
		setting               Mode
		delegated, privileged bool
		want                  Mode
	}{
		{"", false, false, Notify}, {"", true, false, Security}, {"", true, true, Off}, {"", false, true, Off},
		{Off, true, false, Off}, {Notify, true, true, Notify}, {AutoMinor, false, false, AutoMinor}, {Security, false, false, Security},
	} {
		got, err := LocalMode(tc.setting, tc.delegated, tc.privileged)
		if err != nil || got != tc.want {
			t.Fatal(tc, got, err)
		}
	}
	if got, err := LocalMode("all", true, true); got != Off || err == nil {
		t.Fatal("invalid mode failed open")
	}
}

func TestObserveThreeWatermarks(t *testing.T) {
	p := Policy{Schema: 1, Revision: 4, Channel: "stable", MinAgent: "v1.6.0", Targets: []Target{{Role: "agent", OS: "linux", Arch: "arm64", Latest: "v1.11.0", Recommended: "v1.10.0", Security: "v1.8.1", ProtocolMin: 1, ProtocolMax: 2, ReleaseSeq: 11, RolloutPercent: 10, DrainDeadline: "2027-03-01T00:00:00Z"}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	deadline, _ := time.Parse(time.RFC3339, p.Targets[0].DrainDeadline)
	for _, tc := range []struct {
		v, state string
		block    bool
	}{
		{"dev", Unknown, false}, {"wp1a-v2", Unknown, false}, {"v1.5.9", "compatibility", true}, {"v1.8.0", "security", true}, {"v1.9.0", "available", false}, {"v1.10.0", "current", false}, {"v1.11.0", "current", false},
	} {
		v := Status{Role: "agent", OS: "linux", Arch: "arm64", Build: Build{Version: tc.v, ProtocolMin: 1, ProtocolMax: 1}}
		got := p.Assess(v, deadline)
		if got.State != tc.state || got.WouldBlock != tc.block {
			t.Errorf("%s: %+v", tc.v, got)
		}
		if tc.state == "security" && p.Assess(v, deadline.Add(-time.Second)).WouldBlock {
			t.Error("early security deadline")
		}
		v.Arch = "amd64"
		if p.Assess(v, deadline).Recommended != "" {
			t.Error("foreign platform")
		}
	}
}
