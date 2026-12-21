package client

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// This file holds the pure, platform-independent privacy policy used by the
// Windows credential file implementation (perm_windows.go). Keeping the
// decision logic free of syscalls lets it be unit tested on every platform.

// Well-known SIDs trusted to hold access to a private credential file.
const (
	sidLocalSystem    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	sidAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
	sidOwnerRights    = "S-1-3-4"      // OWNER RIGHTS; resolves to the (verified) owner
)

// Win32 file attribute bits that must never appear on a credential file. The
// values come from winnt.h; syscall does not export FILE_ATTRIBUTE_DEVICE.
const (
	fileAttributeDirectory    = 0x00000010
	fileAttributeDevice       = 0x00000040
	fileAttributeReparsePoint = 0x00000400
)

// aceKind classifies an access-control entry for privacy evaluation.
type aceKind int

const (
	// aceAllow is ACCESS_ALLOWED_ACE_TYPE.
	aceAllow aceKind = iota
	// aceDeny is ACCESS_DENIED_ACE_TYPE; it can only remove access.
	aceDeny
	// aceOther is any other type (object, callback, compound or unknown); it
	// cannot be interpreted safely, so it is treated as a potential grant.
	aceOther
)

// securityACE is one DACL entry reduced to what the privacy policy needs.
type securityACE struct {
	Kind aceKind
	SID  string
	// InheritOnly ACEs (INHERIT_ONLY_ACE) only propagate to children and grant
	// nothing on the object itself.
	InheritOnly bool
}

// securitySnapshot is an object's owner and DACL as read from one handle.
type securitySnapshot struct {
	Owner string
	// DACLPresent is false when the descriptor has no DACL at all.
	DACLPresent bool
	// NullDACL is a present but NULL DACL, which grants everyone full access.
	NullDACL bool
	ACEs     []securityACE
}

var sidPattern = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

// validSID reports whether s is a canonical string SID; it also guards SDDL
// construction against injection.
func validSID(s string) bool { return len(s) <= 256 && sidPattern.MatchString(s) }

// trustedPrincipal reports whether sid may hold access to a private file
// belonging to user.
func trustedPrincipal(sid, user string) bool {
	return sid == user || sid == sidLocalSystem || sid == sidAdministrators
}

// evaluatePrivateSecurity decides whether snapshot proves that only user,
// SYSTEM and BUILTIN\Administrators can access the object. Anything it cannot
// prove private is rejected (fail closed):
//   - the DACL must be present and non-NULL;
//   - the owner (who can always rewrite the DACL) must be a trusted principal;
//   - every effective allow ACE, and every ACE of an uninterpretable type,
//     must name a trusted principal (OWNER RIGHTS is accepted because the
//     owner has already been verified). Deny and inherit-only ACEs grant
//     nothing on the object and are ignored.
func evaluatePrivateSecurity(s securitySnapshot, user string) error {
	if !validSID(user) {
		return errors.New("cannot determine the current user SID")
	}
	if !s.DACLPresent {
		return fmt.Errorf("%w: no DACL", ErrNotPrivateFile)
	}
	if s.NullDACL {
		return fmt.Errorf("%w: NULL DACL grants everyone access", ErrNotPrivateFile)
	}
	if !validSID(s.Owner) || !trustedPrincipal(s.Owner, user) {
		return fmt.Errorf("%w: owned by %s", ErrNotPrivateFile, s.Owner)
	}
	for _, ace := range s.ACEs {
		if ace.InheritOnly || ace.Kind == aceDeny {
			continue
		}
		if ace.SID == sidOwnerRights || trustedPrincipal(ace.SID, user) {
			continue
		}
		return fmt.Errorf("%w: access granted to %s", ErrNotPrivateFile, ace.SID)
	}
	return nil
}

// checkPrivateAttributes rejects directories, devices and every reparse point
// (symlink, junction, mount point, cloud placeholder).
func checkPrivateAttributes(attributes uint32) error {
	if attributes&(fileAttributeDirectory|fileAttributeDevice|fileAttributeReparsePoint) != 0 {
		return fmt.Errorf("%w: attributes %#x", ErrNotPrivateFile, attributes)
	}
	return nil
}

// validateRawWindowsPath rejects, before any Abs/Clean normalization, a raw
// credential path that is drive-relative ("C:foo", "C:", resolved against a
// per-drive working directory) or that contains an explicit "." or ".."
// segment (which Clean would silently resolve). Both separators are honoured.
func validateRawWindowsPath(path string) error {
	if path == "" {
		return errors.New("private file path is required")
	}
	if len(path) >= 2 && path[1] == ':' && isASCIILetter(path[0]) && (len(path) == 2 || (path[2] != '\\' && path[2] != '/')) {
		return fmt.Errorf("%w: drive-relative path %q", ErrNotPrivateFile, path)
	}
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." || part == ".." {
			return fmt.Errorf("%w: path %q contains a %q segment", ErrNotPrivateFile, path, part)
		}
	}
	return nil
}

func isASCIILetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// windowsPathChain splits a cleaned absolute Windows path into its volume root
// and the directory/file components below it, in root-to-leaf order. volume
// is filepath.VolumeName(abs) on Windows ("C:", `\\server\share`, `\\?\C:`,
// `\\?\UNC\server\share`). It is pure so the top-down ancestor walk can be
// unit tested on every platform. Relative, volume-less or dot components are
// rejected rather than resolved.
func windowsPathChain(abs, volume string) (root string, components []string, err error) {
	if volume == "" || !strings.HasPrefix(abs, volume) {
		return "", nil, fmt.Errorf("%w: %q is not an absolute volume path", ErrNotPrivateFile, abs)
	}
	rest := abs[len(volume):]
	if rest != "" && rest[0] != '\\' && rest[0] != '/' {
		return "", nil, fmt.Errorf("%w: %q is drive-relative", ErrNotPrivateFile, abs)
	}
	for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." || part == ".." {
			return "", nil, fmt.Errorf("%w: %q is not a cleaned path", ErrNotPrivateFile, abs)
		}
		components = append(components, part)
	}
	return volume + `\`, components, nil
}

// privateSDDL returns a protected (non-inheriting) DACL that grants full
// access only to user and NT AUTHORITY\SYSTEM. "D:P" sets SE_DACL_PROTECTED,
// so ACEs from the parent directory are never inherited. Directory ACEs are
// object- and container-inheritable so new children start private too.
func privateSDDL(user string, directory bool) (string, error) {
	if !validSID(user) {
		return "", errors.New("cannot determine the current user SID")
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	return "D:P(A;" + flags + ";FA;;;" + user + ")(A;" + flags + ";FA;;;SY)", nil
}
