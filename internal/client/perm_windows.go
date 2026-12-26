//go:build windows

package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateFileHint names the platform privacy rule in user-facing errors.
const privateFileHint = "(owner-only DACL)"

// Windows credential privacy.
//
// Go maps NTFS files to synthetic POSIX modes (0666, or 0444 when read-only)
// and os.Chmod only toggles the read-only attribute, so neither the POSIX
// mask nor Chmod(0600) says anything about who can open a file. This file
// instead enforces privacy with the real security descriptor:
//
//   - Ancestors: the cleaned absolute path is walked from the volume root
//     down. Every existing component is opened with FILE_FLAG_BACKUP_SEMANTICS
//     | FILE_FLAG_OPEN_REPARSE_POINT and must be a plain (non-reparse)
//     directory. Any junction, symlink or mount point is refused before
//     anything is created, so a rejected path has no side effects.
//   - Directories: only after the walk succeeds are missing components
//     created, one level at a time; the final credential directory is created
//     with a protected DACL (current user SID from the process token, plus
//     SYSTEM). Every directory below the volume root is held open with
//     FILE_LIST_DIRECTORY and without FILE_SHARE_DELETE from the moment it is
//     verified (hand-over-hand), so no directory on the path can be renamed or
//     replaced while the chain is held, and the leaf's owner/DACL are proven
//     private on its handle. A pre-existing non-private directory is refused.
//   - Write: the verified directory chain stays pinned for the whole operation
//     and is released leaf to root after the file handle is closed. The
//     credential (or temporary) file is created by CreateFile with a
//     SECURITY_ATTRIBUTES holding a protected owner-only DACL, its handle is
//     verified, and its final path must resolve into the pinned directory
//     (volume serial and file index compared) before any byte is written and
//     again after the rename. Failures delete the file through its handle, so
//     cleanup never re-resolves a path.
//   - Read: the same top-down ancestor walk, then the file is opened without
//     following a final reparse point, must be a regular disk file, and its
//     owner and DACL are read from that same handle with GetSecurityInfo and
//     judged by evaluatePrivateSecurity. Content is read from the verified
//     handle, so there is no check-then-open window.

const fileShareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read current user SID: %w", err)
	}
	sid := user.User.Sid.String()
	if !validSID(sid) {
		return "", errors.New("cannot determine the current user SID")
	}
	return sid, nil
}

// privateSecurityAttributes returns SECURITY_ATTRIBUTES whose descriptor is a
// protected DACL granting access only to the current user and SYSTEM.
func privateSecurityAttributes(directory bool) (*windows.SecurityAttributes, error) {
	user, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sddl, err := privateSDDL(user, directory)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build private security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// checkRawPrivatePath rejects drive-relative paths and explicit "." / ".."
// segments before any normalization (see validateRawWindowsPath).
func checkRawPrivatePath(path string) error { return validateRawWindowsPath(path) }

// cleanAbs rejects drive-relative paths and explicit "." / ".." segments in
// the raw input, then returns the cleaned absolute form of path.
func cleanAbs(path string) (string, error) {
	if err := validateRawWindowsPath(path); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// checkPlainDirectory opens path without following a reparse point and
// requires a non-reparse directory. It never creates anything.
func checkPlainDirectory(path string) error {
	h, err := openNoFollow(path, true, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("%w: cannot read attributes of %s: %v", ErrNotPrivateFile, path, err)
	}
	if info.FileAttributes&fileAttributeReparsePoint != 0 {
		return fmt.Errorf("%w: %s is a reparse point", ErrNotPrivateFile, path)
	}
	if info.FileAttributes&fileAttributeDirectory == 0 {
		return fmt.Errorf("%w: %s is not a directory", ErrNotPrivateFile, path)
	}
	return nil
}

// walkExistingChain checks the volume root and then each existing component
// from the root down. It returns the deepest existing directory and the index
// of the first missing component; a reparse point or non-directory anywhere
// on the existing chain is an error.
func walkExistingChain(root string, components []string) (string, int, error) {
	if err := checkPlainDirectory(root); err != nil {
		return "", 0, err
	}
	current := root
	for i, component := range components {
		next := filepath.Join(current, component)
		if err := checkPlainDirectory(next); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return current, i, nil
			}
			return "", 0, err
		}
		current = next
	}
	return current, len(components), nil
}

// checkAncestorsTopDown requires every ancestor directory of path to exist
// and to be a plain directory, checked from the volume root down.
func checkAncestorsTopDown(abs string) error {
	parent := filepath.Dir(abs)
	root, components, err := windowsPathChain(parent, filepath.VolumeName(parent))
	if err != nil {
		return err
	}
	_, missing, err := walkExistingChain(root, components)
	if err != nil {
		return err
	}
	if missing < len(components) {
		return &fs.PathError{Op: "open", Path: abs, Err: fs.ErrNotExist}
	}
	return nil
}

// pinAccess is requested on every directory handle in a pinned chain.
// FILE_LIST_DIRECTORY is a data access, so the handle takes part in NTFS
// sharing checks (MS-FSA 2.1.5.1.2.1-2); a metadata-only open (READ_CONTROL,
// FILE_READ_ATTRIBUTES) would not block a rename even without
// FILE_SHARE_DELETE. Sharing is FILE_SHARE_READ|FILE_SHARE_WRITE only, so no
// pinned directory can be opened for DELETE (renamed, replaced or removed)
// while held, while children can still be created and renamed inside it.
const (
	pinAccess = windows.FILE_LIST_DIRECTORY | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES
	pinShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	pinFlags  = windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT
)

// pinnedDir is a verified private directory together with every ancestor
// below the volume root, each held open with pinAccess/pinShare from the
// moment it was verified (hand-over-hand), so no directory on the path can be
// renamed or replaced while the chain is held.
type pinnedDir struct {
	chain  []windows.Handle // root-to-leaf; the last entry is the directory itself
	handle windows.Handle   // leaf handle, also the last entry of chain
	info   windows.ByHandleFileInformation
	path   string
}

// close releases the chain from the leaf back to the root.
func (p *pinnedDir) close() error {
	if p == nil {
		return nil
	}
	var errs []error
	for i := len(p.chain) - 1; i >= 0; i-- {
		if err := windows.CloseHandle(p.chain[i]); err != nil {
			errs = append(errs, fmt.Errorf("close pinned directory handle: %w", err))
		}
	}
	p.chain, p.handle = nil, windows.InvalidHandle
	return errors.Join(errs...)
}

// pinComponent opens path with pinAccess without following a reparse point,
// requires a plain directory on that same handle, and returns it.
func pinComponent(path string) (windows.Handle, windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	h, err := windows.CreateFile(name, pinAccess, pinShare, nil, windows.OPEN_EXISTING, pinFlags, 0)
	if err != nil {
		return windows.InvalidHandle, info, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, fmt.Errorf("%w: cannot read attributes of %s: %v", ErrNotPrivateFile, path, err)
	}
	if info.FileAttributes&fileAttributeReparsePoint != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, fmt.Errorf("%w: %s is a reparse point", ErrNotPrivateFile, path)
	}
	if info.FileAttributes&fileAttributeDirectory == 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, fmt.Errorf("%w: %s is not a directory", ErrNotPrivateFile, path)
	}
	return h, info, nil
}

func pinPrivateDir(dir string, create bool) (*pinnedDir, error) {
	return pinDirectory(dir, create, true)
}

// pinDirectory walks dir from the volume root down. Each existing component
// below the root is opened and verified with pinAccess and kept open before
// the next one is touched; a reparse point is refused before anything is
// created. Missing components are then created one level at a time (the last
// with a protected private DACL), each opened and pinned before the next is
// created. Only credentials require an existing leaf directory to have
// a private DACL. Settings may live in a shared checkout, but the same
// no-reparse checks and directory pinning apply to both.
func pinDirectory(dir string, create, requirePrivate bool) (pin *pinnedDir, err error) {
	abs, err := cleanAbs(dir)
	if err != nil {
		return nil, err
	}
	root, components, err := windowsPathChain(abs, filepath.VolumeName(abs))
	if err != nil {
		return nil, err
	}
	if len(components) == 0 {
		return nil, fmt.Errorf("%w: a volume root cannot be a private directory", ErrNotPrivateFile)
	}
	// The volume root cannot be renamed; it is verified but not pinned.
	if err = checkPlainDirectory(root); err != nil {
		return nil, err
	}
	pin = &pinnedDir{path: abs, handle: windows.InvalidHandle}
	defer func() {
		if err != nil {
			err = errors.Join(err, pin.close())
			pin = nil
		}
	}()
	current := root
	missing := len(components)
	for i, component := range components {
		next := filepath.Join(current, component)
		h, info, openErr := pinComponent(next)
		if openErr != nil {
			if errors.Is(openErr, fs.ErrNotExist) {
				missing = i
				break
			}
			return pin, openErr
		}
		pin.chain, pin.handle, pin.info = append(pin.chain, h), h, info
		current = next
	}
	if missing < len(components) && !create {
		return pin, &fs.PathError{Op: "open", Path: abs, Err: fs.ErrNotExist}
	}
	for i := missing; i < len(components); i++ {
		current = filepath.Join(current, components[i])
		var sa *windows.SecurityAttributes
		if i == len(components)-1 {
			if sa, err = privateSecurityAttributes(true); err != nil {
				return pin, err
			}
		}
		name, nameErr := windows.UTF16PtrFromString(current)
		if nameErr != nil {
			return pin, nameErr
		}
		createErr := windows.CreateDirectory(name, sa)
		runtime.KeepAlive(sa)
		if createErr != nil && !errors.Is(createErr, windows.ERROR_ALREADY_EXISTS) {
			return pin, &fs.PathError{Op: "mkdir", Path: current, Err: createErr}
		}
		// A component raced into existence as a junction is refused here.
		h, info, openErr := pinComponent(current)
		if openErr != nil {
			return pin, openErr
		}
		pin.chain, pin.handle, pin.info = append(pin.chain, h), h, info
	}
	if !requirePrivate {
		return pin, nil
	}
	if pin.info, err = verifyHandle(pin.handle, true); err != nil {
		// A pre-existing directory that other users can reach is refused rather
		// than having its ACL rewritten; a new directory is created private.
		return pin, fmt.Errorf("directory %s is not private to the current user; use a new directory, which is created with a protected DACL: %w", abs, err)
	}
	return pin, nil
}

// finalPath returns the normalized final path of an open handle.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

// sameFileID compares NTFS file identity (volume serial and file index).
func sameFileID(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh && a.FileIndexLow == b.FileIndexLow
}

// verifyLocation proves that the open file h is named base directly inside
// the pinned directory: its final path must equal the pinned directory's
// current final path plus base, the directory named by that path must have
// the pinned directory's volume serial and file index, and h must be on the
// same volume.
func verifyLocation(h windows.Handle, pin *pinnedDir, base string) error {
	fileFinal, err := finalPath(h)
	if err != nil {
		return fmt.Errorf("%w: cannot resolve credential path: %v", ErrNotPrivateFile, err)
	}
	dirFinal, err := finalPath(pin.handle)
	if err != nil {
		return fmt.Errorf("%w: cannot resolve pinned directory: %v", ErrNotPrivateFile, err)
	}
	if !strings.EqualFold(fileFinal, strings.TrimSuffix(dirFinal, `\`)+`\`+base) {
		return fmt.Errorf("%w: credential resolved outside the pinned directory", ErrNotPrivateFile)
	}
	dh, err := openNoFollow(filepath.Dir(fileFinal), true, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return fmt.Errorf("%w: cannot open credential directory: %v", ErrNotPrivateFile, err)
	}
	defer windows.CloseHandle(dh)
	var dirInfo, fileInfo windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(dh, &dirInfo); err != nil || !sameFileID(dirInfo, pin.info) {
		return fmt.Errorf("%w: credential directory is not the pinned directory", ErrNotPrivateFile)
	}
	if err = windows.GetFileInformationByHandle(h, &fileInfo); err != nil || fileInfo.VolumeSerialNumber != pin.info.VolumeSerialNumber {
		return fmt.Errorf("%w: credential is not on the pinned directory's volume", ErrNotPrivateFile)
	}
	return nil
}

// deleteByHandle marks an open file for deletion without resolving a path.
// The handle must have been opened with DELETE access.
func deleteByHandle(h windows.Handle) error {
	disposition := byte(1) // FILE_DISPOSITION_INFO.DeleteFile = TRUE
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disposition, 1); err != nil {
		return fmt.Errorf("delete uncommitted credential file: %w", err)
	}
	return nil
}

// openNoFollow opens path without following a final reparse point.
func openNoFollow(path string, directory bool, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	share := uint32(windows.FILE_SHARE_READ)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		share = fileShareAll
	}
	h, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return windows.InvalidHandle, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// handleSecurity reads the owner and DACL of an open handle.
func handleSecurity(h windows.Handle) (securitySnapshot, error) {
	var s securitySnapshot
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return s, fmt.Errorf("%w: cannot read security descriptor: %v", ErrNotPrivateFile, err)
	}
	defer runtime.KeepAlive(sd)
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		s.Owner = owner.String()
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("%w: cannot read DACL: %v", ErrNotPrivateFile, err)
	}
	s.DACLPresent = true
	if dacl == nil {
		s.NullDACL = true
		return s, nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return s, fmt.Errorf("%w: cannot read ACE %d: %v", ErrNotPrivateFile, i, err)
		}
		entry := securityACE{Kind: aceOther, InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
			// Both types share the ACCESS_ALLOWED_ACE layout: header, mask, SID.
			entry.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
			entry.Kind = aceAllow
			if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
				entry.Kind = aceDeny
			}
		}
		// Other ACE types keep an empty SID and are rejected unless inherit-only.
		s.ACEs = append(s.ACEs, entry)
	}
	return s, nil
}

// verifyHandle proves that an open handle is a private regular file (or, for
// directory, a private non-reparse directory) and returns its information.
func verifyHandle(h windows.Handle, directory bool) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return info, fmt.Errorf("%w: cannot read file information: %v", ErrNotPrivateFile, err)
	}
	if directory {
		if info.FileAttributes&fileAttributeDirectory == 0 || info.FileAttributes&(fileAttributeReparsePoint|fileAttributeDevice) != 0 {
			return info, fmt.Errorf("%w: not a plain directory", ErrNotPrivateFile)
		}
	} else {
		if err := checkPrivateAttributes(info.FileAttributes); err != nil {
			return info, err
		}
		if kind, err := windows.GetFileType(h); err != nil || kind != windows.FILE_TYPE_DISK {
			return info, fmt.Errorf("%w: not a disk file", ErrNotPrivateFile)
		}
	}
	snapshot, err := handleSecurity(h)
	if err != nil {
		return info, err
	}
	user, err := currentUserSID()
	if err != nil {
		return info, err
	}
	return info, evaluatePrivateSecurity(snapshot, user)
}

func verifyPrivateFile(path string, _ fs.FileInfo) error {
	abs, err := cleanAbs(path)
	if err != nil {
		return err
	}
	if err = checkAncestorsTopDown(abs); err != nil {
		return err
	}
	h, err := openNoFollow(abs, false, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	_, err = verifyHandle(h, false)
	return err
}

func readPrivateFile(path string, limit int64) ([]byte, error) {
	abs, err := cleanAbs(path)
	if err != nil {
		return nil, err
	}
	if err = checkAncestorsTopDown(abs); err != nil {
		return nil, err
	}
	h, err := openNoFollow(abs, false, windows.FILE_GENERIC_READ)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), abs)
	defer f.Close()
	info, err := verifyHandle(h, false)
	if err != nil {
		return nil, err
	}
	size := int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
	if limit > 0 && size > limit {
		return nil, ErrPrivateFileTooLarge
	}
	reader := io.Reader(f)
	if limit > 0 {
		reader = io.LimitReader(f, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, ErrPrivateFileTooLarge
	}
	return data, nil
}

func ensurePrivateDir(dir string) error {
	pin, err := pinPrivateDir(dir, true)
	if err != nil {
		return err
	}
	return pin.close()
}

// pinnedFile is a credential file being written inside a pinned directory.
type pinnedFile struct {
	file      *os.File
	handle    windows.Handle
	committed bool
}

// finish deletes an uncommitted file through its handle, then closes it;
// both failures are reported.
func (p *pinnedFile) finish() error {
	var deleteErr error
	if !p.committed {
		deleteErr = deleteByHandle(p.handle)
	}
	closeErr := p.file.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf("close credential file: %w", closeErr)
	}
	return errors.Join(deleteErr, closeErr)
}

// createPinnedFile creates base inside the pinned directory with a protected
// owner-only DACL applied by CreateFile itself, then proves the handle is a
// private regular file located in the pinned directory before returning it.
func createPinnedFile(pin *pinnedDir, base string) (*pinnedFile, error) {
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `\/:`) {
		return nil, fmt.Errorf("%w: invalid file name %q", ErrNotPrivateFile, base)
	}
	sa, err := privateSecurityAttributes(false)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(pin.path, base)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// DELETE allows handle-based cleanup; full sharing lets os.Rename
	// (MoveFileEx) move the file while this handle stays open. The protected
	// DACL still limits every opener to the current user and SYSTEM.
	h, err := windows.CreateFile(name, windows.FILE_GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.DELETE, fileShareAll, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sa)
	if err != nil {
		return nil, &fs.PathError{Op: "create", Path: path, Err: err}
	}
	pf := &pinnedFile{file: os.NewFile(uintptr(h), path), handle: h}
	if _, err = verifyHandle(h, false); err == nil {
		err = verifyLocation(h, pin, base)
	}
	if err != nil {
		return nil, errors.Join(err, pf.finish())
	}
	return pf, nil
}

func (p *pinnedFile) writeAndSync(data []byte) error {
	if _, err := p.file.Write(data); err != nil {
		return err
	}
	return p.file.Sync()
}

func writePrivateFile(path string, data []byte) error {
	return writeAtomicFile(path, data, true)
}

// ReadSettingsFile permits existing workspace ACLs, never a reparse point.
// Keep the parent pinned until the data has been read from the checked handle.
func ReadSettingsFile(path string) ([]byte, error) {
	abs, err := cleanAbs(path)
	if err != nil {
		return nil, err
	}
	pin, err := pinDirectory(filepath.Dir(abs), false, false)
	if err != nil {
		return nil, err
	}
	defer pin.close()
	h, err := openNoFollow(abs, false, windows.FILE_GENERIC_READ)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), abs)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, err
	}
	if err = checkPrivateAttributes(info.FileAttributes); err != nil {
		return nil, err
	}
	if kind, err := windows.GetFileType(h); err != nil || kind != windows.FILE_TYPE_DISK {
		return nil, ErrNotPrivateFile
	}
	if err = verifyLocation(h, pin, filepath.Base(abs)); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// WriteSettingsFile retains the protected file DACL without imposing a
// credential directory DACL on an existing editor or project workspace.
func WriteSettingsFile(path string, data []byte) error {
	return writeAtomicFile(path, data, false)
}

func writeAtomicFile(path string, data []byte, credential bool) (err error) {
	abs, err := cleanAbs(path)
	if err != nil {
		return err
	}
	pin, err := pinDirectory(filepath.Dir(abs), !credential, credential)
	if err != nil {
		return err
	}
	// Deferred calls run in reverse order: the temporary file is finished
	// (deleted through its handle unless committed, then closed) before the
	// directory chain is released from the leaf back to the root.
	defer func() { err = errors.Join(err, pin.close()) }()
	if !credential {
		if st, e := os.Lstat(abs); e == nil {
			if !st.Mode().IsRegular() {
				return ErrNotPrivateFile
			}
			// Reparse points such as cloud placeholders can report a regular mode.
			attr, e := windows.UTF16PtrFromString(abs)
			if e != nil {
				return e
			}
			attrs, e := windows.GetFileAttributes(attr)
			if e != nil {
				return e
			}
			if e = checkPrivateAttributes(attrs); e != nil {
				return e
			}
		} else if !errors.Is(e, fs.ErrNotExist) {
			return e
		}
	}
	var suffix [12]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return err
	}
	tmpBase := ".client-" + hex.EncodeToString(suffix[:])
	tmp, err := createPinnedFile(pin, tmpBase)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, tmp.finish()) }()
	if err = tmp.writeAndSync(data); err != nil {
		return err
	}
	// No directory on the path can be renamed or replaced while the chain is
	// held, so both names resolve inside the pinned directory; MoveFileEx
	// replaces an existing credential.
	if err = os.Rename(filepath.Join(pin.path, tmpBase), abs); err != nil {
		return err
	}
	// The open handle follows the file: prove it now carries the final name
	// inside the pinned directory, or delete it wherever it landed.
	if err = verifyLocation(tmp.handle, pin, filepath.Base(abs)); err != nil {
		return err
	}
	tmp.committed = true
	return nil
}

func createPrivateFile(path string, data []byte) (err error) {
	abs, err := cleanAbs(path)
	if err != nil {
		return err
	}
	pin, err := pinPrivateDir(filepath.Dir(abs), false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, pin.close()) }()
	file, err := createPinnedFile(pin, filepath.Base(abs))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.finish()) }()
	if err = file.writeAndSync(data); err != nil {
		return err
	}
	file.committed = true
	return nil
}
