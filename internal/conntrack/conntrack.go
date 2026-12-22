// Package conntrack reads the kernel's connection tracking table so a gateway
// can attribute translated connections to the LAN host behind them.
package conntrack

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/nl"
)

const maxEntries = 262144

type key struct {
	proto          uint8
	client, server netip.AddrPort
}

// Table maps translated connections to their original client. It needs
// CAP_NET_ADMIN for every refresh.
type Table struct {
	conn *nl.Conn
	m    atomic.Pointer[generations]
}

// generations keeps the previous dump as well, because connections are still
// being exported shortly after the kernel forgets them.
type generations struct{ cur, old map[key]netip.Addr }

func (g *generations) current() map[key]netip.Addr {
	if g == nil {
		return nil
	}
	return g.cur
}

// Open connects to ctnetlink and reads the table once, so that missing
// permissions or kernel support show up at startup.
func Open() (*Table, error) {
	c, err := nl.Dial(unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	t := &Table{conn: c}
	if err := t.refresh(); err != nil {
		c.Close()
		return nil, err
	}
	return t, nil
}

// Run refreshes the table until ctx ends, then closes the socket.
func (t *Table) Run(ctx context.Context, interval time.Duration, log *slog.Logger) {
	defer t.conn.Close()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := t.refresh(); err != nil {
				log.Warn("reading conntrack table", "err", err)
			}
		}
	}
}

func (t *Table) refresh() error {
	m := map[key]netip.Addr{}
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		const ctGet = unix.NFNL_SUBSYS_CTNETLINK<<8 | 1 // IPCTNL_MSG_CT_GET
		if err := t.conn.Dump(ctGet, []byte{family, 0, 0, 0}, func(b []byte) { parse(b, m) }); err != nil {
			return err
		}
	}
	t.m.Store(&generations{cur: m, old: t.m.Load().current()})
	return nil
}

// Original implements engine.NATLookup.
func (t *Table) Original(proto uint8, client, server netip.AddrPort) (netip.Addr, bool) {
	g := t.m.Load()
	if g == nil {
		return netip.Addr{}, false
	}
	k := key{proto, client, server}
	a, ok := g.cur[k]
	if !ok {
		a, ok = g.old[k]
	}
	return a, ok
}

type tuple struct {
	proto    uint8
	src, dst netip.AddrPort
}

// parse adds a conntrack entry to m if its source address was translated.
func parse(b []byte, m map[key]netip.Addr) {
	if len(b) < 4 || len(m) >= maxEntries {
		return
	}
	var orig, reply tuple
	nl.Attrs(b[4:], func(typ uint16, data []byte) { // skip struct nfgenmsg
		switch typ {
		case 1: // CTA_TUPLE_ORIG
			orig = parseTuple(data)
		case 2: // CTA_TUPLE_REPLY
			reply = parseTuple(data)
		}
	})
	if !orig.src.IsValid() || !reply.dst.IsValid() || orig.src.Addr() == reply.dst.Addr() {
		return
	}
	// On the WAN side the packet travels reply.dst -> reply.src.
	m[key{orig.proto, reply.dst, reply.src}] = orig.src.Addr()
}

func parseTuple(b []byte) (t tuple) {
	var src, dst netip.Addr
	var sport, dport uint16
	nl.Attrs(b, func(typ uint16, data []byte) {
		switch typ {
		case 1: // CTA_TUPLE_IP
			nl.Attrs(data, func(typ uint16, a []byte) {
				if ip, ok := netip.AddrFromSlice(a); ok {
					if typ == 1 || typ == 3 {
						src = ip
					} else if typ == 2 || typ == 4 {
						dst = ip
					}
				}
			})
		case 2: // CTA_TUPLE_PROTO
			nl.Attrs(data, func(typ uint16, a []byte) {
				switch {
				case typ == 1 && len(a) >= 1:
					t.proto = a[0]
				case typ == 2 && len(a) >= 2:
					sport = binary.BigEndian.Uint16(a)
				case typ == 3 && len(a) >= 2:
					dport = binary.BigEndian.Uint16(a)
				}
			})
		}
	})
	if src.IsValid() && dst.IsValid() {
		t.src, t.dst = netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	}
	return t
}
