// Package procattr maps local connections to the processes that own them, using
// netlink sock_diag and /proc.
package procattr

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/nl"
)

const (
	minInterval = 100 * time.Millisecond // between refreshes
	maxInterval = 5 * time.Second
	keepClosed  = 6 * time.Minute // remember closed sockets until their flows are exported
	maxSockets  = 100000
)

type conn struct {
	proto         uint8
	local, remote netip.AddrPort // remote is zero for unconnected UDP
}

type proc struct {
	pid  int
	name string
}

type socket struct {
	proc
	uid   uint32
	inode uint32
	seen  time.Time
}

// Attributor keeps a table of local sockets and their owners.
type Attributor struct {
	diag *nl.Conn
	log  *slog.Logger
	kick chan struct{}

	mu      sync.RWMutex
	sockets map[conn]socket
	self    map[netip.Addr]bool
	users   map[uint32]string

	owners map[uint32]proc // inode to process, used by refresh only
}

// Open connects to sock_diag. No privileges are needed to list sockets, but
// seeing other users' processes takes CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH.
func Open(log *slog.Logger) (*Attributor, error) {
	c, err := nl.Dial(unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	a := &Attributor{diag: c, log: log, kick: make(chan struct{}, 1), sockets: map[conn]socket{}, users: map[uint32]string{}, owners: map[uint32]proc{}}
	if err := a.refresh(time.Now()); err != nil {
		c.Close()
		return nil, err
	}
	return a, nil
}

// Kick requests a refresh soon. It never blocks.
func (a *Attributor) Kick() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// Run refreshes the table until ctx ends, then closes the netlink socket.
func (a *Attributor) Run(ctx context.Context) {
	defer a.diag.Close()
	tick := time.NewTicker(maxInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-a.kick:
		}
		if err := a.refresh(time.Now()); err != nil {
			a.log.Warn("listing sockets", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(minInterval):
		}
	}
}

func (a *Attributor) refresh(now time.Time) error {
	found := map[conn]socket{}
	for _, proto := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
			req := make([]byte, 56) // struct inet_diag_req_v2
			req[0], req[1] = family, proto
			binary.NativeEndian.PutUint32(req[4:], ^uint32(1<<10)) // all states but LISTEN
			err := a.diag.Dump(unix.SOCK_DIAG_BY_FAMILY, req, func(b []byte) {
				if c, s, ok := parseDiag(b, proto); ok && len(found) < maxSockets {
					s.seen = now
					found[c] = s
				}
			})
			if err != nil {
				return err
			}
		}
	}
	a.resolve(found)
	self := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, ad := range addrs {
		if p, err := netip.ParsePrefix(ad.String()); err == nil {
			self[p.Addr().Unmap()] = true
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.self = self
	for c, s := range a.sockets {
		if now.Sub(s.seen) > keepClosed || len(a.sockets) > maxSockets {
			delete(a.sockets, c)
		}
	}
	for c, s := range found {
		// TIME_WAIT sockets have no inode; keep the owner seen earlier.
		if old, ok := a.sockets[c]; ok && s.pid == 0 && old.pid != 0 && (s.inode == 0 || s.inode == old.inode) {
			old.seen = now
			s = old
		}
		if _, ok := a.users[s.uid]; !ok && s.inode != 0 {
			a.users[s.uid] = userName(s.uid)
		}
		a.sockets[c] = s
	}
	return nil
}

func userName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}

// resolve fills in process details, walking /proc only when there are sockets
// it has not seen before.
func (a *Attributor) resolve(found map[conn]socket) {
	owners, missing := map[uint32]proc{}, false
	for _, s := range found {
		if s.inode == 0 {
			continue
		}
		p, ok := a.owners[s.inode]
		if !ok {
			missing = true
		}
		owners[s.inode] = p // unresolvable sockets are remembered as such
	}
	if missing {
		walkProc(owners)
	}
	a.owners = owners
	for c, s := range found {
		s.proc = owners[s.inode]
		found[c] = s
	}
}

// walkProc sets the owner of every inode already present in owners.
func walkProc(owners map[uint32]proc) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := "/proc/" + e.Name()
		fds, err := os.ReadDir(dir + "/fd") // fails for other users' processes without privileges
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			ino, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSuffix(ino, "]"), 10, 32)
			if err != nil {
				continue
			}
			if p, want := owners[uint32(n)]; want && p.pid == 0 {
				if name == "" {
					comm, _ := os.ReadFile(dir + "/comm")
					name = decode.CleanText(comm, 32)
				}
				owners[uint32(n)] = proc{pid, name}
			}
		}
	}
}

// parseDiag decodes a struct inet_diag_msg.
func parseDiag(b []byte, proto uint8) (conn, socket, bool) {
	if len(b) < 72 {
		return conn{}, socket{}, false
	}
	v4 := b[0] == unix.AF_INET
	endpoint := func(port, addr []byte) netip.AddrPort {
		a := netip.AddrFrom16([16]byte(addr)).Unmap()
		if v4 {
			a = netip.AddrFrom4([4]byte(addr[:4]))
		}
		return netip.AddrPortFrom(a, binary.BigEndian.Uint16(port))
	}
	c := conn{proto: proto, local: endpoint(b[4:], b[8:24]), remote: endpoint(b[6:], b[24:40])}
	if c.remote.Port() == 0 {
		c.remote = netip.AddrPort{}
	}
	return c, socket{uid: binary.NativeEndian.Uint32(b[64:]), inode: binary.NativeEndian.Uint32(b[68:])}, true
}

// Lookup returns the process owning the local end of a flow, or zero values.
func (a *Attributor) Lookup(f *flows.Flow) (pid int, process, username string) {
	client, server := netip.AddrPortFrom(f.Client, f.ClientPort), netip.AddrPortFrom(f.Server, f.ServerPort)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, e := range [2][2]netip.AddrPort{{client, server}, {server, client}} {
		local, remote := e[0], e[1]
		if !a.self[local.Addr()] {
			continue
		}
		s, ok := a.sockets[conn{f.Proto, local, remote}]
		if !ok && f.Proto == decode.ProtoUDP {
			any4, any6 := netip.IPv4Unspecified(), netip.IPv6Unspecified()
			for _, l := range []netip.Addr{local.Addr(), any4, any6} {
				if s, ok = a.sockets[conn{f.Proto, netip.AddrPortFrom(l, local.Port()), netip.AddrPort{}}]; ok {
					break
				}
			}
		}
		if ok {
			return s.pid, s.name, a.users[s.uid]
		}
	}
	return 0, "", ""
}
