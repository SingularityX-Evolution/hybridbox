//go:build linux

package bds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Linux include/uapi/linux/nbd.h uses _IO(0xab, n).
const (
	nbdSetSock       = 0xab00
	nbdSetBlockSize  = 0xab01
	nbdDoIt          = 0xab03
	nbdClearSock     = 0xab04
	nbdSetSizeBlocks = 0xab07
	nbdDisconnect    = 0xab08
	nbdSetTimeout    = 0xab09
	nbdSetFlags      = 0xab0a
)

type linuxKernel struct{ remote bool }
type linuxSlot struct {
	*os.File // independent slot lock
	device   *os.File
	sys      string
	rdev     uint64
	remote   bool
	seconds  uint64
	previous queueLimits
}

func (s *linuxSlot) Rdev() uint64 { return s.rdev }

// AttachKernel requires the host initial PID namespace so that the thread
// ID running NBD_DO_IT matches the owner reported in /sys/block/nbdX/pid.
func AttachKernel(ctx context.Context, v *Volume, cfg KernelConfig) (*Attachment, error) {
	return attachKernel(ctx, v, cfg, linuxKernel{}, 5*time.Second)
}

func (k linuxKernel) lock(n int) (kernelSlot, error) {
	name := fmt.Sprintf("nbd%d", n)
	lock, err := os.OpenFile("/run/hbx-"+name+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = flockRetry(func() error { return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	d, err := os.OpenFile("/dev/"+name, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		lock.Close()
		if errors.Is(err, syscall.EBUSY) {
			return nil, ErrBusy
		}
		return nil, err
	}
	s := &linuxSlot{File: lock, device: d, sys: "/sys/block/" + name, remote: k.remote}
	if err = s.verify(); err != nil {
		d.Close()
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *linuxSlot) verify() error {
	// Validate the device number against sysfs before issuing any ioctl.
	var st syscall.Stat_t
	if err := syscall.Fstat(int(s.device.Fd()), &st); err != nil {
		return err
	}
	id, err := os.ReadFile(s.sys + "/dev")
	if err != nil {
		return err
	}
	dev := uint64(st.Rdev)
	major := dev>>8&0xfff | dev>>32&0xfffff000
	minor := dev&255 | dev>>12&0xffffff00
	if st.Mode&syscall.S_IFMT != syscall.S_IFBLK || major != 43 || strings.TrimSpace(string(id)) != fmt.Sprintf("%d:%d", major, minor) {
		return ErrRange
	}
	if err = flockRetry(func() error { return syscall.Flock(int(s.device.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }); errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrBusy
	}
	if err != nil {
		return err
	}
	s.rdev = dev
	return nil
}

func (s *linuxSlot) pid() (int, error) {
	raw, err := os.ReadFile(s.sys + "/pid")
	if errors.Is(err, os.ErrNotExist) {
		_, err = os.Stat(s.sys + "/dev")
		return 0, err
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(raw)))
}

// sysfs reports capacity in 512-byte sectors even with a 4 KiB block size.
// Probe the locked device first, then repeat on a fresh open as a VMM would.
func (s *linuxSlot) capacityReady(size uint64) (bool, error) {
	raw, err := os.ReadFile(s.sys + "/size")
	if err != nil {
		return false, err
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || sectors != size/512 {
		return false, err
	}
	// Publishing the disk can reset read-ahead. Check the limits again
	// before opening a descriptor that may trigger a partition scan.
	if s.remote {
		if err := tuneRemoteQueue(s.sys+"/queue", s.seconds); err != nil {
			return false, err
		}
	}
	if ok, err := blockCapacity(s.device, size); err != nil || !ok {
		return false, err
	}
	f, err := os.OpenFile(s.device.Name(), os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFBLK || uint64(st.Rdev) != s.rdev {
		return false, ErrRange
	}
	return blockCapacity(f, size)
}

func blockCapacity(f *os.File, size uint64) (bool, error) {
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil || end < 0 || uint64(end) != size {
		return false, err
	}
	// Linux BLKGETSIZE64 encodes sizeof(size_t) but returns a uint64.
	const blkGetSize64 = 0x80001272 | unsafe.Sizeof(uintptr(0))<<16
	const blkSSZGet = 0x1268
	var bytes uint64
	var logical uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&bytes)))
	if errno != 0 {
		return false, errno
	}
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkSSZGet, uintptr(unsafe.Pointer(&logical)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return false, errno
	}
	return bytes == size && logical == PageSize, nil
}

func (linuxKernel) pair() (net.Conn, net.Conn, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	server, client := os.NewFile(uintptr(fds[0]), "nbd-server"), os.NewFile(uintptr(fds[1]), "nbd-client")
	defer server.Close()
	defer client.Close()
	a, err := net.FileConn(server)
	if err != nil {
		return nil, nil, err
	}
	b, err := net.FileConn(client)
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	return a, b, nil
}

func (s *linuxSlot) ioctl(cmd, arg uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, s.device.Fd(), cmd, arg)
	runtime.KeepAlive(s.device)
	if errno != 0 {
		return fmt.Errorf("bds: ioctl %#x: %w", cmd, errno)
	}
	return nil
}

func (s *linuxSlot) bind(c net.Conn) error {
	f, err := c.(*net.UnixConn).File()
	if err != nil {
		return err
	}
	defer f.Close()
	if err = s.ioctl(nbdSetSock, f.Fd()); errors.Is(err, syscall.EBUSY) {
		return ErrBusy
	}
	return err
}

func (s *linuxSlot) configure(block, blocks, flags, seconds uint64) error {
	if uint64(uintptr(blocks)) != blocks || blocks > (1<<63-1)/PageSize {
		return ErrRange
	}
	if s.remote {
		// The verified device and the slot lock stay pinned across configuration.
		// Set limits before NBD_DO_IT can publish the disk.
		prev, err := readQueueLimits(s.sys + "/queue")
		if err != nil {
			return err
		}
		s.previous = prev
		s.seconds = seconds
	}
	for _, op := range [][2]uintptr{{nbdSetBlockSize, uintptr(block)}, {nbdSetSizeBlocks, uintptr(blocks)}, {nbdSetFlags, uintptr(flags)}, {nbdSetTimeout, uintptr(seconds)}} {
		if err := s.ioctl(op[0], op[1]); err != nil {
			return err
		}
	}
	if s.remote {
		return tuneRemoteQueue(s.sys+"/queue", seconds)
	}
	return nil
}
func (s *linuxSlot) run(started chan<- int) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	started <- syscall.Gettid()
	return s.ioctl(nbdDoIt, 0)
}
func (s *linuxSlot) flush() error      { return s.device.Sync() }
func (s *linuxSlot) disconnect() error { return s.ioctl(nbdDisconnect, 0) }
func (s *linuxSlot) clear() error      { return s.ioctl(nbdClearSock, 0) }
func (s *linuxSlot) closeDevice() error {
	var err error
	if s.previous.max != 0 {
		err = s.previous.apply(s.sys + "/queue")
	}
	return errors.Join(err, s.device.Close())
}

// LockIdleKernelSlot pins the verified device while a crashed worker's
// instance is retired. Never clear a socket or disconnect a replacement.
func LockIdleKernelSlot(slot int, rdev uint64) (io.Closer, error) {
	if slot < 0 || slot > 65535 {
		return nil, ErrRange
	}
	raw, err := (linuxKernel{}).lock(slot)
	if err != nil {
		return nil, err
	}
	s := raw.(*linuxSlot)
	pid, err := s.pid()
	size, e := os.ReadFile(s.sys + "/size")
	if err != nil || e != nil || pid != 0 || strings.TrimSpace(string(size)) != "0" || (rdev != 0 && s.rdev != rdev) {
		return nil, errors.Join(ErrBusy, err, e, s.closeDevice(), s.Close())
	}
	return idleSlot{s}, nil
}

type idleSlot struct{ *linuxSlot }

func (s idleSlot) Close() error { return errors.Join(s.closeDevice(), s.linuxSlot.Close()) }

// AttachKernelConn binds a private, authenticated Unix socket served by a
// separate lease holder. The caller must run in the initial PID namespace.
// Dial is called only after locking and checking an idle slot.
func AttachKernelConn(ctx context.Context, size uint64, cfg KernelConfig, dial func() (*net.UnixConn, error)) (*Attachment, error) {
	if dial == nil {
		return nil, ErrRange
	}
	return attachSource(ctx, kernelSource{size: size, dial: func() (net.Conn, error) { return dial() }}, cfg, linuxKernel{remote: true}, 5*time.Second)
}
