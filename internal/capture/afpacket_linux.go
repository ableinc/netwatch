package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/decode"
)

const pollInterval = 250 * time.Millisecond

// Options configure live capture.
type Options struct {
	Interface   string
	Filter      string
	Snaplen     int
	Promiscuous bool
	BlockSize   int // bytes, power of two multiple of the page size
	Blocks      int
}

// AFPacket captures from an interface through an AF_PACKET socket.
type AFPacket struct {
	opts   Options
	fd     int
	ring   []byte // nil when falling back to recvfrom
	link   decode.LinkType
	loop   bool
	log    *slog.Logger
	mu     sync.Mutex // guards socket options against Close
	closed bool

	received, dropped atomic.Uint64
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// OpenLive opens an interface for capture. It needs CAP_NET_RAW; privileges
// can be dropped as soon as it returns.
func OpenLive(o Options, log *slog.Logger) (_ *AFPacket, err error) {
	ifi, err := net.InterfaceByName(o.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", o.Interface, err)
	}
	a := &AFPacket{opts: o, log: log, loop: ifi.Flags&net.FlagLoopback != 0}
	if a.link, err = linkTypeOf(o.Interface); err != nil {
		return nil, err
	}
	// Protocol 0 keeps the socket silent until the filter and ring are ready.
	a.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("opening a raw socket needs CAP_NET_RAW (run as root, use the systemd unit, or setcap cap_net_raw,cap_net_admin+ep): %w", err)
		}
		return nil, fmt.Errorf("opening AF_PACKET socket: %w", err)
	}
	defer func() {
		if err != nil {
			a.Close()
		}
	}()
	if err = a.SetSnaplen(o.Snaplen); err != nil {
		return nil, err
	}
	if rerr := a.setupRing(); rerr != nil {
		log.Warn("TPACKET_V3 ring unavailable, using slower recvfrom capture", "err", rerr)
		// The ring request may have failed half way; start from a clean socket.
		unix.Close(a.fd)
		if a.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil {
			return nil, fmt.Errorf("opening AF_PACKET socket: %w", err)
		}
		if err = a.SetSnaplen(o.Snaplen); err != nil {
			return nil, err
		}
		_ = unix.SetsockoptInt(a.fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	}
	if o.Promiscuous && !a.loop {
		mreq := unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC}
		if err = unix.SetsockoptPacketMreq(a.fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			return nil, fmt.Errorf("enabling promiscuous mode: %w", err)
		}
	}
	if err = unix.Bind(a.fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return nil, fmt.Errorf("binding to %s: %w", o.Interface, err)
	}
	return a, nil
}

// Supported reports whether frames of the interface can be decoded.
func Supported(iface string) bool {
	_, err := linkTypeOf(iface)
	return err == nil
}

func linkTypeOf(iface string) (decode.LinkType, error) {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/type")
	if err != nil {
		return 0, fmt.Errorf("reading interface type: %w", err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	switch n {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
		return decode.LinkEthernet, nil
	case unix.ARPHRD_NONE, unix.ARPHRD_PPP, unix.ARPHRD_RAWIP, unix.ARPHRD_TUNNEL, unix.ARPHRD_TUNNEL6, unix.ARPHRD_SIT:
		return decode.LinkRaw, nil
	}
	return 0, fmt.Errorf("interface %s has unsupported hardware type %d", iface, n)
}

func (a *AFPacket) setupRing() error {
	if err := unix.SetsockoptInt(a.fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return fmt.Errorf("TPACKET_V3: %w", err)
	}
	const frame = 2048
	req := unix.TpacketReq3{
		Block_size:     uint32(a.opts.BlockSize),
		Block_nr:       uint32(a.opts.Blocks),
		Frame_size:     frame,
		Frame_nr:       uint32(a.opts.BlockSize / frame * a.opts.Blocks),
		Retire_blk_tov: 100, // ms until a partly filled block is handed over
	}
	if err := unix.SetsockoptTpacketReq3(a.fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != nil {
		return fmt.Errorf("PACKET_RX_RING: %w", err)
	}
	ring, err := unix.Mmap(a.fd, 0, a.opts.BlockSize*a.opts.Blocks, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	a.ring = ring
	return nil
}

// SetSnaplen reattaches the filter with a new snap length. It needs no
// privileges, so payload capture can widen it at run time.
func (a *AFPacket) SetSnaplen(n int) error {
	prog, err := CompileFilter(a.opts.Filter, a.link, n)
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return fmt.Errorf("assembling filter: %w", err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return net.ErrClosed
	}
	err = unix.SetsockoptSockFprog(a.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
	if err != nil {
		return fmt.Errorf("attaching filter: %w", err)
	}
	return nil
}

func (a *AFPacket) LinkType() decode.LinkType { return a.link }

// Stats implements Source. Reading the kernel counters resets them, so they
// are accumulated here.
func (a *AFPacket) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		if a.ring != nil {
			if s, err := unix.GetsockoptTpacketStatsV3(a.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
				a.received.Add(uint64(s.Packets)) // includes drops
				a.dropped.Add(uint64(s.Drops))
			}
		} else if s, err := unix.GetsockoptTpacketStats(a.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
			a.received.Add(uint64(s.Packets))
			a.dropped.Add(uint64(s.Drops))
		}
	}
	return Stats{Received: a.received.Load(), Dropped: a.dropped.Load()}
}

// Close releases the socket and ring. Run must have returned.
func (a *AFPacket) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	if a.ring != nil {
		_ = unix.Munmap(a.ring)
	}
	return unix.Close(a.fd)
}

// Run implements Source.
func (a *AFPacket) Run(ctx context.Context, h Handler) error {
	if a.ring == nil {
		return a.runRecv(ctx, h)
	}
	for block := 0; ctx.Err() == nil; {
		b := a.ring[block*a.opts.BlockSize:][:a.opts.BlockSize]
		status := (*uint32)(unsafe.Pointer(&b[blkStatusOff]))
		if atomic.LoadUint32(status)&unix.TP_STATUS_USER == 0 {
			h.Flush()
			if err := a.wait(ctx); err != nil {
				return err
			}
			continue
		}
		walkBlock(b, a.loop, h.Frame)
		h.Flush()
		atomic.StoreUint32(status, unix.TP_STATUS_KERNEL)
		block = (block + 1) % a.opts.Blocks
	}
	return nil
}

// wait blocks until the socket is readable or the poll interval passes. An
// interface going down is not fatal: the kernel resumes delivery when it
// comes back.
func (a *AFPacket) wait(ctx context.Context) error {
	fds := []unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN | unix.POLLERR}}
	if _, err := unix.Poll(fds, int(pollInterval.Milliseconds())); err != nil && err != unix.EINTR {
		return fmt.Errorf("poll: %w", err)
	}
	if fds[0].Revents&unix.POLLERR != 0 {
		if errno, _ := unix.GetsockoptInt(a.fd, unix.SOL_SOCKET, unix.SO_ERROR); errno != 0 {
			a.log.Warn("capture socket error, waiting for the interface", "err", unix.Errno(errno))
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}

func (a *AFPacket) runRecv(ctx context.Context, h Handler) error {
	buf := make([]byte, maxFrame)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(a.fd, buf, unix.MSG_DONTWAIT|unix.MSG_TRUNC)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR || err == unix.ENETDOWN:
			h.Flush()
			if err := a.wait(ctx); err != nil {
				return err
			}
			continue
		case err != nil:
			return fmt.Errorf("recvfrom: %w", err)
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && a.loop && ll.Pkttype == packetOutgoing {
			continue
		}
		h.Frame(Frame{Data: buf[:min(n, len(buf))], Time: time.Now(), WireLen: n})
	}
	return nil
}
