package client

import (
	"errors"
	"strings"
	"testing"
)

const testUser = "S-1-5-21-1004336348-1177238915-682003330-1001"

func privateSnapshot(aces ...securityACE) securitySnapshot {
	return securitySnapshot{Owner: testUser, DACLPresent: true, ACEs: aces}
}

func TestEvaluatePrivateSecurityAcceptsOwnerOnlyDACLs(t *testing.T) {
	for name, s := range map[string]securitySnapshot{
		"user and system": privateSnapshot(securityACE{Kind: aceAllow, SID: testUser}, securityACE{Kind: aceAllow, SID: sidLocalSystem}),
		"administrators":  privateSnapshot(securityACE{Kind: aceAllow, SID: testUser}, securityACE{Kind: aceAllow, SID: sidAdministrators}),
		"admin owner":     {Owner: sidAdministrators, DACLPresent: true, ACEs: []securityACE{{Kind: aceAllow, SID: testUser}}},
		"system owner":    {Owner: sidLocalSystem, DACLPresent: true, ACEs: []securityACE{{Kind: aceAllow, SID: testUser}}},
		"owner rights":    privateSnapshot(securityACE{Kind: aceAllow, SID: sidOwnerRights}),
		"deny everyone":   privateSnapshot(securityACE{Kind: aceDeny, SID: "S-1-1-0"}, securityACE{Kind: aceAllow, SID: testUser}),
		"inherit only":    privateSnapshot(securityACE{Kind: aceAllow, SID: "S-1-3-0", InheritOnly: true}, securityACE{Kind: aceAllow, SID: testUser}),
		"inherit only ?":  privateSnapshot(securityACE{Kind: aceOther, InheritOnly: true}, securityACE{Kind: aceAllow, SID: testUser}),
		"empty DACL":      privateSnapshot(),
	} {
		if err := evaluatePrivateSecurity(s, testUser); err != nil {
			t.Errorf("%s: private descriptor rejected: %v", name, err)
		}
	}
}

func TestEvaluatePrivateSecurityFailsClosed(t *testing.T) {
	for name, s := range map[string]securitySnapshot{
		"no DACL":             {Owner: testUser},
		"NULL DACL":           {Owner: testUser, DACLPresent: true, NullDACL: true},
		"foreign owner":       {Owner: "S-1-5-21-1-2-3-1002", DACLPresent: true, ACEs: []securityACE{{Kind: aceAllow, SID: testUser}}},
		"missing owner":       {DACLPresent: true, ACEs: []securityACE{{Kind: aceAllow, SID: testUser}}},
		"everyone":            privateSnapshot(securityACE{Kind: aceAllow, SID: testUser}, securityACE{Kind: aceAllow, SID: "S-1-1-0"}),
		"users":               privateSnapshot(securityACE{Kind: aceAllow, SID: testUser}, securityACE{Kind: aceAllow, SID: "S-1-5-32-545"}),
		"authenticated users": privateSnapshot(securityACE{Kind: aceAllow, SID: "S-1-5-11"}),
		"another user":        privateSnapshot(securityACE{Kind: aceAllow, SID: "S-1-5-21-1-2-3-1002"}),
		"unknown ACE type":    privateSnapshot(securityACE{Kind: aceOther}),
		"unknown ACE foreign": privateSnapshot(securityACE{Kind: aceOther, SID: "S-1-1-0"}),
	} {
		err := evaluatePrivateSecurity(s, testUser)
		if !errors.Is(err, ErrNotPrivateFile) {
			t.Errorf("%s: non-private descriptor accepted or misclassified: %v", name, err)
		}
	}
	if err := evaluatePrivateSecurity(privateSnapshot(), ""); err == nil {
		t.Fatal("unknown current user accepted")
	}
	if err := evaluatePrivateSecurity(privateSnapshot(), "S-1-5-21-1;(A;;FA;;;WD)"); err == nil {
		t.Fatal("malformed current user SID accepted")
	}
}

func TestCheckPrivateAttributes(t *testing.T) {
	for _, attributes := range []uint32{0x20 /* archive */, 0x80 /* normal */, 0x01 /* read-only */, 0x2000 /* not indexed */} {
		if err := checkPrivateAttributes(attributes); err != nil {
			t.Errorf("attributes %#x rejected: %v", attributes, err)
		}
	}
	for _, attributes := range []uint32{fileAttributeDirectory, fileAttributeDevice, fileAttributeReparsePoint, 0x20 | fileAttributeReparsePoint} {
		if err := checkPrivateAttributes(attributes); !errors.Is(err, ErrNotPrivateFile) {
			t.Errorf("attributes %#x accepted: %v", attributes, err)
		}
	}
}

func TestPrivateSDDLIsProtectedOwnerOnly(t *testing.T) {
	file, err := privateSDDL(testUser, false)
	if err != nil {
		t.Fatal(err)
	}
	if file != "D:P(A;;FA;;;"+testUser+")(A;;FA;;;SY)" {
		t.Fatalf("unexpected file SDDL %q", file)
	}
	dir, err := privateSDDL(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, "D:P(") || !strings.Contains(dir, "(A;OICI;FA;;;"+testUser+")") || !strings.Contains(dir, "(A;OICI;FA;;;SY)") || strings.Count(dir, "(A;") != 2 {
		t.Fatalf("unexpected directory SDDL %q", dir)
	}
	for _, bad := range []string{"", "S-1", "S-1-5-21-1)(A;;FA;;;WD", "WD", "S-1-5-21-1;", "s-1-5-18"} {
		if _, err := privateSDDL(bad, false); err == nil {
			t.Errorf("SID %q accepted into SDDL", bad)
		}
	}
}

func TestWindowsPathChainIsRootToLeaf(t *testing.T) {
	for _, tc := range []struct {
		abs, volume, root string
		components        []string
	}{
		{`C:\Users\alice\.sbx`, `C:`, `C:\`, []string{"Users", "alice", ".sbx"}},
		{`C:\`, `C:`, `C:\`, nil},
		{`\\server\share\team\hbx`, `\\server\share`, `\\server\share\`, []string{"team", "hbx"}},
		{`\\?\C:\Users\alice`, `\\?\C:`, `\\?\C:\`, []string{"Users", "alice"}},
		{`\\?\UNC\server\share\x`, `\\?\UNC\server\share`, `\\?\UNC\server\share\`, []string{"x"}},
	} {
		root, components, err := windowsPathChain(tc.abs, tc.volume)
		if err != nil || root != tc.root || strings.Join(components, "|") != strings.Join(tc.components, "|") {
			t.Errorf("%s: got root=%q components=%q err=%v", tc.abs, root, components, err)
		}
	}
	for _, tc := range []struct{ abs, volume string }{
		{`Users\alice`, ``},
		{`C:Users\alice`, `C:`},
		{`C:\Users\..\alice`, `C:`},
		{`C:\Users\.\alice`, `C:`},
		{`D:\x`, `C:`},
	} {
		if _, _, err := windowsPathChain(tc.abs, tc.volume); !errors.Is(err, ErrNotPrivateFile) {
			t.Errorf("%s (volume %q): unsafe path accepted: %v", tc.abs, tc.volume, err)
		}
	}
}

func TestValidateRawWindowsPathRejectsDriveRelativeAndDotSegments(t *testing.T) {
	for _, ok := range []string{
		`C:\Users\alice\.sbx\client.json`,
		`c:/Users/alice/.sbx/client.json`,
		`.sbx\client.json`,
		`.sbx/client.json`,
		`\\server\share\hbx\client.json`,
		`\\?\C:\Users\alice\client.json`,
		`client.json`,
		`..hidden\client.json`,
	} {
		if err := validateRawWindowsPath(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		``,
		`C:`,
		`C:foo`,
		`c:foo\client.json`,
		`C:..\client.json`,
		`.\client.json`,
		`./client.json`,
		`..\client.json`,
		`C:\Users\..\alice\client.json`,
		`C:/Users/./alice/client.json`,
		`.sbx\.`,
		`\\server\share\..\other`,
	} {
		if err := validateRawWindowsPath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
