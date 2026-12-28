package upgrader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"golang.org/x/sys/windows"
)

const live = "hbx.exe"

type platformDir struct {
	path    string
	handles []windows.Handle
	volume  uint32
}

func (d platformDir) Close() error {
	for i := len(d.handles) - 1; i >= 0; i-- {
		windows.CloseHandle(d.handles[i])
	}
	return nil
}

func openDirectory(dir string) (platformDir, error) {
	vol := filepath.VolumeName(dir)
	if len(vol) != 2 || vol[1] != ':' || strings.Contains(dir[2:], ":") {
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
	// Pin the entire chain without FILE_SHARE_DELETE. The existing client
	// routine also validates the leaf owner/DACL. Never provision a missing path.
	path := vol
	for _, part := range strings.Split(dir[3:], "\\") {
		path += "\\" + part
		p, e := windows.UTF16PtrFromString(path)
		if e != nil {
			d.Close()
			return platformDir{}, errUnsafe
		}
		h, e := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if e != nil {
			d.Close()
			return platformDir{}, e
		}
		d.handles = append(d.handles, h)
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &info) != nil || info.VolumeSerialNumber != d.volume || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
			d.Close()
			return platformDir{}, errUnsafe
		}
	}
	if client.EnsurePrivateDir(dir) != nil {
		d.Close()
		return platformDir{}, errUnsafe
	}
	return d, nil
}
func (d platformDir) openFile(name string, flag int) (*os.File, error) {
	path := filepath.Join(d.path, name)
	if flag&os.O_CREATE != 0 {
		if err := client.CreatePrivateFile(path, nil); err != nil && (flag&os.O_EXCL != 0 || !errors.Is(err, os.ErrExist)) {
			return nil, err
		}
	}
	if _, err := client.LstatPrivateFile(path); err != nil {
		return nil, err
	}
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	access := uint32(windows.GENERIC_READ)
	if flag&(os.O_RDWR|os.O_WRONLY) != 0 {
		access |= windows.GENERIC_WRITE
	}
	h, e := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 || info.VolumeSerialNumber != d.volume || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		windows.CloseHandle(h)
		return nil, errUnsafe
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
func (d platformDir) remove(name string) error { return os.Remove(filepath.Join(d.path, name)) }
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
