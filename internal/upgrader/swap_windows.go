package upgrader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	live = "hbx.exe"
	// Metadata-only handles do not enforce the NTFS share-delete exclusion.
	directoryAccess = windows.FILE_LIST_DIRECTORY | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES
	pinShare        = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	directoryFlags  = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS
)

type platformDir struct {
	path    string
	handles []windows.Handle
	volume  uint32
	leaf    windows.ByHandleFileInformation
	user    string
}

func (d platformDir) Close() error {
	for i := len(d.handles) - 1; i >= 0; i-- {
		windows.CloseHandle(d.handles[i])
	}
	return nil
}

func openDirectory(dir string) (platformDir, error) {
	vol := filepath.VolumeName(dir)
	if len(dir) <= 3 || len(vol) != 2 || vol[1] != ':' || strings.Contains(dir[2:], ":") {
		return platformDir{}, errUnsafe
	}
	drive, e := windows.UTF16PtrFromString(vol + "\\")
	if e != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return platformDir{}, errUnsafe
	}
	var fs [32]uint16
	d := platformDir{path: dir}
	if windows.GetVolumeInformation(drive, nil, 0, &d.volume, nil, nil, &fs[0], uint32(len(fs))) != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return platformDir{}, errUnsafe
	}
	token, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return platformDir{}, e
	}
	d.user = token.User.Sid.String()
	if d.user == "" {
		return platformDir{}, errUnsafe
	}

	// Pin each component before opening its child. Never create a missing root.
	path := vol
	for _, part := range strings.Split(dir[3:], "\\") {
		path += "\\" + part
		h, info, e := pinDirectory(path)
		if e != nil {
			d.Close()
			return platformDir{}, e
		}
		d.handles = append(d.handles, h)
		if info.VolumeSerialNumber != d.volume {
			d.Close()
			return platformDir{}, errUnsafe
		}
		d.leaf = info
	}
	if !privateHandle(d.handles[len(d.handles)-1], d.user) {
		d.Close()
		return platformDir{}, errUnsafe
	}
	return d, nil
}

func pinDirectory(path string) (windows.Handle, windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return windows.InvalidHandle, info, e
	}
	h, e := windows.CreateFile(p, directoryAccess, pinShare, nil, windows.OPEN_EXISTING, directoryFlags, 0)
	if e != nil {
		return windows.InvalidHandle, info, e
	}
	if windows.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != windows.FILE_ATTRIBUTE_DIRECTORY {
		windows.CloseHandle(h)
		return windows.InvalidHandle, info, errUnsafe
	}
	return h, info, nil
}

// Match internal/client's private-file policy without closing and reopening
// the object. Only the user, LocalSystem and Administrators may own it or
// receive access. OWNER RIGHTS refers to that already-verified owner.
func privateHandle(h windows.Handle, user string) bool {
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return false
	}
	defer runtime.KeepAlive(sd)
	trusted := func(sid string) bool { return sid == user || sid == "S-1-5-18" || sid == "S-1-5-32-544" }
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || !trusted(owner.String()) {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid != "S-1-3-4" && !trusted(sid) {
			return false
		}
	}
	return true
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, e := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if e != nil {
			return "", e
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

func (d platformDir) verifyFile(h windows.Handle, name string) error {
	kind, e := windows.GetFileType(h)
	var info windows.ByHandleFileInformation
	if e != nil || kind != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(h, &info) != nil ||
		info.NumberOfLinks != 1 || info.VolumeSerialNumber != d.leaf.VolumeSerialNumber ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		!privateHandle(h, d.user) {
		return errUnsafe
	}

	resolved, e := finalPath(h)
	if e != nil {
		return errUnsafe
	}
	parent, e := finalPath(d.handles[len(d.handles)-1])
	if e != nil || !strings.EqualFold(resolved, filepath.Join(parent, name)) {
		return errUnsafe
	}
	ph, id, e := pinDirectory(filepath.Dir(resolved))
	if e != nil {
		return errUnsafe
	}
	defer windows.CloseHandle(ph)
	if id.VolumeSerialNumber != d.leaf.VolumeSerialNumber || id.FileIndexHigh != d.leaf.FileIndexHigh || id.FileIndexLow != d.leaf.FileIndexLow {
		return errUnsafe
	}
	return nil
}

func (d platformDir) openFile(name string, flag int) (*os.File, error) {
	path := filepath.Join(d.path, name)
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	access := uint32(windows.GENERIC_READ | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if flag&(os.O_RDWR|os.O_WRONLY) != 0 {
		access |= windows.GENERIC_WRITE
	}
	disposition := uint32(windows.OPEN_EXISTING)
	var sa *windows.SecurityAttributes
	if flag&os.O_CREATE != 0 {
		disposition = windows.OPEN_ALWAYS
		if flag&os.O_EXCL != 0 {
			disposition = windows.CREATE_NEW
		}
		// Apply a protected DACL at creation, even if the parent has inheritable ACEs.
		sd, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + d.user + ")(A;;FA;;;SY)")
		if e != nil {
			return nil, e
		}
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	}
	h, e := windows.CreateFile(p, access, pinShare|windows.FILE_SHARE_DELETE, sa, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	runtime.KeepAlive(sa)
	if e != nil {
		return nil, e
	}
	if e = d.verifyFile(h, name); e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	return os.NewFile(uintptr(h), path), nil
}
func fileID(f *os.File) (string, error) {
	var info windows.ByHandleFileInformation
	e := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info)
	return fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), e
}
func lockBusy(err error) bool { return errors.Is(err, windows.ERROR_LOCK_VIOLATION) }
func tryLock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY|windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}
func (d platformDir) remove(name string) error {
	p, e := windows.UTF16PtrFromString(filepath.Join(d.path, name))
	if e != nil {
		return e
	}
	h, e := windows.CreateFile(p, windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, pinShare, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(h)
	if e = d.verifyFile(h, name); e != nil {
		return e
	}
	disposition := byte(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disposition, 1)
}
func (d platformDir) move(from, to string, replace bool) error {
	a, e := windows.UTF16PtrFromString(filepath.Join(d.path, from))
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(filepath.Join(d.path, to))
	if e != nil {
		return e
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(a, b, flags)
}
func (s *StateStore) publish(j *Journal) error {
	return doubleRename(s.move, live, live+".old", live+".new")
}
func (s *StateStore) restore(j *Journal) error {
	return doubleRename(s.move, live, live+".failed", live+".old")
}
func (s *StateStore) oldMatches(im image, j *Journal) bool {
	return im.Digest == j.Previous.Digest && im.ID == j.OriginalID
}

func SystemClock() (Stamp, error) {
	var info struct {
		ID    windows.GUID
		Type  uint32
		Flags uint64
	}
	if e := windows.NtQuerySystemInformation(windows.SystemBootEnvironmentInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); e != nil {
		return Stamp{}, e
	}
	return Stamp{info.ID.String(), windows.DurationSinceBoot()}, nil
}
