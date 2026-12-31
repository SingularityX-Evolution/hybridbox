package bds

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	nbdMagic         uint64 = 0x4e42444d41474943
	optionMagic      uint64 = 0x49484156454f5054
	optionReplyMagic uint64 = 0x3e889045565a9
	requestMagic     uint32 = 0x25609513
	replyMagic       uint32 = 0x67446698
	fixedNewstyle           = 1
	noZeroes                = 2
	exportFlags      uint16 = 1 | 4 | 8 | 32 // HAS_FLAGS, SEND_FLUSH, SEND_FUA, SEND_TRIM
	optName                 = 1
	optAbort                = 2
	optInfo                 = 6
	optGo                   = 7
	repAck                  = 1
	repInfo                 = 3
	repUnsupported          = 0x80000001
	repInvalid              = 0x80000003
	repUnknown              = 0x80000006
	maxOption               = 1 << 20
	cmdRead                 = 0
	cmdWrite                = 1
	cmdDisc                 = 2
	cmdFlush                = 3
	cmdTrim                 = 4
	flagFUA                 = 1
	nbdEIO                  = 5
	nbdEINVAL               = 22
	nbdENOSPC               = 28
)

var errProtocol = errors.New("bds: invalid NBD framing")

type option struct {
	Magic        uint64
	Code, Length uint32
}

func optionReply(c net.Conn, code, reply uint32, payload []byte) error {
	h := order.AppendUint64(nil, optionReplyMagic)
	h = order.AppendUint32(h, code)
	h = order.AppendUint32(h, reply)
	h = order.AppendUint32(h, uint32(len(payload)))
	_, err := c.Write(append(h, payload...))
	return err
}

func parseInfo(p []byte) (name string, blocks bool, err error) {
	if len(p) < 6 {
		return "", false, errProtocol
	}
	n := order.Uint32(p)
	if n > 4096 || n > uint32(len(p)-6) {
		return "", false, errProtocol
	}
	name = string(p[4 : 4+n])
	count := order.Uint16(p[4+n:])
	rest := p[6+n:]
	if len(rest) != int(count)*2 {
		return "", false, errProtocol
	}
	for len(rest) > 0 {
		if order.Uint16(rest) == 3 {
			blocks = true
		}
		rest = rest[2:]
	}
	return name, blocks, nil
}

// An empty token is reserved for the pre-authenticated kernel transport.
func (v *Volume) negotiate(c net.Conn, token string, acquire func() error) (bool, error) {
	hello := order.AppendUint64(nil, nbdMagic)
	hello = order.AppendUint64(hello, optionMagic)
	if _, err := c.Write(order.AppendUint16(hello, fixedNewstyle|noZeroes)); err != nil {
		return false, err
	}
	var flags uint32
	if err := binary.Read(c, order, &flags); err != nil {
		return false, err
	}
	if flags&fixedNewstyle == 0 || flags & ^uint32(fixedNewstyle|noZeroes) != 0 {
		return false, errProtocol
	}
	export := order.AppendUint16(order.AppendUint64(nil, v.opts.Size), exportFlags)
	validName := func(name string) bool {
		if token != "" {
			return subtle.ConstantTimeCompare([]byte(name), []byte(token)) == 1
		}
		return name == "" || name == v.opts.VolumeID
	}
	for {
		var opt option
		if err := binary.Read(c, order, &opt); err != nil {
			return false, err
		}
		if opt.Magic != optionMagic || opt.Length > maxOption {
			return false, errProtocol
		}
		p := make([]byte, opt.Length)
		if _, err := io.ReadFull(c, p); err != nil {
			return false, err
		}
		reply := uint32(repUnsupported)
		switch opt.Code {
		case optAbort:
			if len(p) == 0 {
				return false, optionReply(c, opt.Code, repAck, nil)
			}
			reply = repInvalid
		case optName:
			if !validName(string(p)) {
				return false, errProtocol
			}
			if acquire != nil {
				if err := acquire(); err != nil {
					return false, err
				}
			}
			if flags&noZeroes == 0 {
				export = append(export, make([]byte, 124)...)
			}
			_, err := c.Write(export)
			return true, err
		case optInfo, optGo:
			name, blocks, err := parseInfo(p)
			if err != nil {
				reply = repInvalid
				break
			}
			if !validName(name) {
				if token != "" {
					return false, errors.Join(errProtocol, optionReply(c, opt.Code, repUnknown, nil))
				}
				reply = repUnknown
				break
			}
			if opt.Code == optGo && acquire != nil {
				if err = acquire(); err != nil {
					return false, err
				}
			}
			if err = optionReply(c, opt.Code, repInfo, append([]byte{0, 0}, export...)); err != nil {
				return false, err
			}
			if blocks {
				minimum := uint32(1)
				if token != "" {
					minimum = 512
				}
				sizes := order.AppendUint32([]byte{0, 3}, minimum)
				sizes = order.AppendUint32(sizes, PageSize)
				sizes = order.AppendUint32(sizes, MaxRequest)
				if err = optionReply(c, opt.Code, repInfo, sizes); err != nil {
					return false, err
				}
			}
			reply = repAck
		}
		if err := optionReply(c, opt.Code, reply, nil); err != nil {
			return false, err
		}
		if opt.Code == optGo && reply == repAck {
			return true, nil
		}
	}
}

type request struct {
	Magic          uint32
	Flags, Command uint16
	Cookie, Offset uint64
	Length         uint32
}

func (v *Volume) execute(ctx context.Context, r request, data []byte) ([]byte, uint32) {
	if v.opts.check(r.Command == cmdRead) != nil {
		return nil, nbdEIO
	}
	if r.Flags & ^uint16(flagFUA) != 0 {
		return nil, nbdEINVAL
	}
	fua := r.Flags&flagFUA != 0
	n := uint64(r.Length)
	var err error
	if r.Command == cmdFlush {
		if r.Offset != 0 || n != 0 {
			return nil, nbdEINVAL
		}
		err = v.Flush()
	} else {
		if !v.valid(r.Offset, n) {
			if n != 0 && n <= MaxRequest && r.Command == cmdWrite {
				return nil, nbdENOSPC
			}
			return nil, nbdEINVAL
		}
		switch r.Command {
		case cmdWrite:
			err = v.Write(ctx, r.Offset, data, fua)
		case cmdTrim:
			err = v.Trim(ctx, r.Offset, n, fua)
		case cmdRead:
			if fua {
				return nil, nbdEINVAL
			}
			buf := make([]byte, r.Length)
			if err = v.Read(ctx, r.Offset, buf); err == nil {
				return buf, 0
			}
		default:
			return nil, nbdEINVAL
		}
	}
	if errors.Is(err, ErrFull) {
		return nil, nbdENOSPC
	}
	if err != nil {
		return nil, nbdEIO
	}
	return nil, 0
}

// ServeConn owns c until DISC, ABORT, cancellation or transport error. It
// processes requests in wire order, including overlapping writes and FLUSH.
// No structured replies, TLS or multi-connection support are negotiated.
func (v *Volume) ServeConn(ctx context.Context, c net.Conn) error {
	defer c.Close()
	if f := v.opts.Fence; f != nil {
		session, _, err := f.binding(v.opts.WriterEpoch)
		if err != nil {
			return err
		}
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(session, func() { cancel(); c.Close() })
		defer stop()
		ctx = child
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if serve, err := v.negotiate(c, "", nil); err != nil || !serve {
		return err
	}
	return v.transmit(ctx, c)
}

func (v *Volume) transmit(ctx context.Context, c net.Conn) error {
	for {
		var r request
		if err := binary.Read(c, order, &r); err != nil {
			return err
		}
		if r.Magic != requestMagic {
			return errProtocol
		}
		if r.Command == cmdDisc {
			if r.Length != 0 || r.Offset != 0 || r.Flags != 0 {
				return errProtocol
			}
			return nil
		}
		var data []byte
		if r.Command == cmdWrite {
			// Refuse unbounded drains. Consume every bounded invalid write so the
			// following request header stays on a known boundary.
			if r.Length > MaxRequest {
				return errProtocol
			}
			data = make([]byte, r.Length)
			if _, err := io.ReadFull(c, data); err != nil {
				return err
			}
		}
		buf, errno := v.execute(ctx, r, data)
		// A blocked socket must not deliver a successful reply after expiry.
		if f := v.opts.Fence; f != nil {
			var deadline time.Time
			if r.Command != cmdRead || !v.opts.AllowStaleReads {
				now := time.Now()
				_, left, err := f.binding(v.opts.WriterEpoch)
				if err != nil {
					buf, errno = nil, nbdEIO
				} else {
					deadline = now.Add(left)
				}
			}
			if err := c.SetWriteDeadline(deadline); err != nil {
				return err
			}
		}
		reply := order.AppendUint32(nil, replyMagic)
		reply = order.AppendUint32(reply, errno)
		reply = order.AppendUint64(reply, r.Cookie)
		if _, err := c.Write(reply); err != nil {
			return err
		}
		if len(buf) != 0 {
			if _, err := c.Write(buf); err != nil {
				return err
			}
		}
	}
}
