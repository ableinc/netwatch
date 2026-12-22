// Package nl is a minimal netlink client for dump requests.
package nl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

const hdrLen = 16

var errShort = errors.New("netlink: truncated message")

// Conn is a netlink socket. Dumps are serialized.
type Conn struct {
	mu  sync.Mutex
	fd  int
	seq uint32
	buf []byte
}

// Dial opens a netlink socket for a protocol such as unix.NETLINK_SOCK_DIAG.
func Dial(proto int) (*Conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	c := &Conn{fd: fd, buf: make([]byte, 1<<18)}
	err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	}
	if err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("netlink setup", err)
	}
	return c, nil
}

// Close closes the socket.
func (c *Conn) Close() error { return unix.Close(c.fd) }

// Dump sends a dump request and calls fn with the payload of every reply.
func (c *Conn) Dump(typ uint16, payload []byte, fn func([]byte)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	req := make([]byte, hdrLen, hdrLen+len(payload))
	ne := binary.NativeEndian
	ne.PutUint32(req, uint32(hdrLen+len(payload)))
	ne.PutUint16(req[4:], typ)
	ne.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(req[8:], c.seq)
	req = append(req, payload...)
	if err := unix.Sendto(c.fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return os.NewSyscallError("netlink send", err)
	}
	for {
		n, _, err := unix.Recvfrom(c.fd, c.buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("netlink receive", err)
		}
		done, err := Messages(c.buf[:n], c.seq, fn)
		if done || err != nil {
			return err
		}
	}
}

// Messages walks a datagram of netlink messages, passing on payloads that
// belong to seq. done reports the end of the dump.
func Messages(b []byte, seq uint32, fn func([]byte)) (done bool, err error) {
	ne := binary.NativeEndian
	for len(b) >= hdrLen {
		l := int(ne.Uint32(b))
		if l < hdrLen || l > len(b) {
			return false, errShort
		}
		body := b[hdrLen:l]
		if ne.Uint32(b[8:]) == seq {
			switch ne.Uint16(b[4:]) {
			case unix.NLMSG_DONE:
				return true, nil
			case unix.NLMSG_ERROR:
				if len(body) < 4 {
					return false, errShort
				}
				if code := int32(ne.Uint32(body)); code != 0 {
					return false, fmt.Errorf("netlink: %w", unix.Errno(-code))
				}
				return true, nil
			case unix.NLMSG_NOOP:
			default:
				fn(body)
			}
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return false, nil
}

// Attrs calls fn for each attribute in b, with flag bits removed from the type.
func Attrs(b []byte, fn func(typ uint16, data []byte)) {
	ne := binary.NativeEndian
	for len(b) >= 4 {
		l := int(ne.Uint16(b))
		if l < 4 || l > len(b) {
			return
		}
		fn(ne.Uint16(b[2:])&0x3fff, b[4:l])
		b = b[min((l+3)&^3, len(b)):]
	}
}
