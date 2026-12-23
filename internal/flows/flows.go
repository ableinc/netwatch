// Package flows tracks bidirectional connections in a bounded table.
package flows

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// Encryption says what is known about a flow's confidentiality.
type Encryption uint8

const (
	EncUnknown Encryption = iota
	EncYes
	EncNo
)

func (e Encryption) String() string { return [...]string{"unknown", "yes", "no"}[e%3] }

// MarshalText implements encoding.TextMarshaler.
func (e Encryption) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// Flow is one connection, oriented client to server. "Out" counts bytes from
// client to server and "In" the reverse.
type Flow struct {
	ID         uint64     `json:"id,string"`
	Client     netip.Addr `json:"client"`
	Server     netip.Addr `json:"server"`
	ClientPort uint16     `json:"client_port"`
	ServerPort uint16     `json:"server_port"`
	Proto      uint8      `json:"-"`
	ClientMAC  decode.MAC `json:"-"`
	ServerMAC  decode.MAC `json:"-"`
	VLAN       uint16     `json:"vlan,omitzero"`

	Start    time.Time `json:"start"`
	Last     time.Time `json:"last"`
	BytesOut uint64    `json:"bytes_out"`
	BytesIn  uint64    `json:"bytes_in"`
	PktsOut  uint64    `json:"packets_out"`
	PktsIn   uint64    `json:"packets_in"`

	FlagsOut uint8  `json:"-"`
	FlagsIn  uint8  `json:"-"`
	State    string `json:"state,omitzero"`
	Retrans  uint32 `json:"retransmits"` // hint: also counts reordered segments

	App       string     `json:"app"`
	Domain    string     `json:"domain,omitzero"`
	DomainSrc string     `json:"domain_source,omitzero"` // sni, host or dns
	ALPN      string     `json:"alpn,omitzero"`
	ECH       bool       `json:"ech,omitzero"`
	Encrypted Encryption `json:"encrypted"`
	Sensitive string     `json:"sensitive,omitzero"` // category only, never content

	Ext any `json:"-"` // per-flow inspection state, owned by the worker
}

// ProtoName returns the transport protocol name.
func ProtoName(p uint8) string {
	switch p {
	case decode.ProtoTCP:
		return "tcp"
	case decode.ProtoUDP:
		return "udp"
	case decode.ProtoICMP:
		return "icmp"
	case decode.ProtoICMPv6:
		return "icmp6"
	case 2:
		return "igmp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	}
	return "other"
}

// TCP states, as seen by a passive observer.
const (
	StateSynSent     = "syn_sent"
	StateSynRecv     = "syn_received"
	StateEstablished = "established"
	StateClosing     = "closing"
	StateClosed      = "closed"
	StateReset       = "reset"
)

// Export is a snapshot of a flow plus what changed since its last export.
type Export struct {
	Flow
	DBytesOut, DBytesIn, DPktsOut, DPktsIn uint64
	First                                  bool // first export of this flow
	Final                                  bool // the flow left the table
}

// Config sets the table limits.
type Config struct {
	Max           int
	IdleTimeout   time.Duration // UDP and others
	TCPIdle       time.Duration
	ActiveTimeout time.Duration
}

const (
	closedLinger = 5 * time.Second
	// firstExport is when a new flow is first reported, so that alerts do not
	// wait for the active timeout.
	firstExport = 5 * time.Second
)

type key struct {
	a, b   [16]byte
	pa, pb uint16
	proto  uint8
	vlan   uint16
}

type entry struct {
	Flow
	key        key
	prev, next *entry // LRU list, most recent first
	clientIsA  bool
	nextOut    uint32 // next expected TCP sequence number per direction
	nextIn     uint32
	haveOut    bool
	haveIn     bool
	exported   time.Time
	exports    int
	lastTotals [4]uint64
}

// Table is a flow table with least-recently-used eviction. It is not safe for
// concurrent use; callers own the locking.
type Table struct {
	cfg     Config
	m       map[key]*entry
	lru     entry // sentinel
	free    *entry
	Evicted atomic.Uint64
}

var nextID atomic.Uint64

func init() { nextID.Store(uint64(time.Now().UnixNano())) }

// NewTable returns an empty table.
func NewTable(cfg Config) *Table {
	t := &Table{cfg: cfg, m: make(map[key]*entry)}
	t.lru.prev, t.lru.next = &t.lru, &t.lru
	return t
}

// Len returns the number of tracked flows.
func (t *Table) Len() int { return len(t.m) }

func makeKey(p *decode.Packet) (k key, srcIsA bool) {
	s, d := p.Src.As16(), p.Dst.As16()
	k.proto, k.vlan = p.Proto, p.VLAN
	srcIsA = true
	for i := range s {
		if s[i] != d[i] {
			srcIsA = s[i] < d[i]
			break
		}
		if i == 15 {
			srcIsA = p.SrcPort <= p.DstPort
		}
	}
	if srcIsA {
		k.a, k.b, k.pa, k.pb = s, d, p.SrcPort, p.DstPort
	} else {
		k.a, k.b, k.pa, k.pb = d, s, p.DstPort, p.SrcPort
	}
	return k, srcIsA
}

// clientSends guesses whether the packet travels client to server.
func clientSends(p *decode.Packet) bool {
	if p.Proto == decode.ProtoTCP && p.TCPFlags&SYNACK != 0 {
		switch p.TCPFlags & SYNACK {
		case decode.SYN:
			return true
		case SYNACK:
			return false
		}
	}
	if p.Dst.IsMulticast() || p.SrcPort == p.DstPort {
		return true
	}
	// Mid-stream: the well-known side is the server.
	srcLow, dstLow := p.SrcPort < 1024, p.DstPort < 1024
	if srcLow != dstLow {
		return dstLow
	}
	if srcEph, dstEph := p.SrcPort >= 32768, p.DstPort >= 32768; srcEph != dstEph {
		return srcEph
	}
	return true
}

// SYNACK is the flag pair of a connection reply.
const SYNACK = decode.SYN | decode.ACK

// Update accounts one IP packet. It returns the live flow, whether the packet
// was sent by the client, and whether the flow is new. Flows displaced by this
// packet are passed to emit.
func (t *Table) Update(p *decode.Packet, emit func(Export)) (f *Flow, fromClient, isNew bool) {
	k, srcIsA := makeKey(p)
	e := t.m[k]
	if e != nil && p.Proto == decode.ProtoTCP && p.TCPFlags&SYNACK == decode.SYN && (e.State == StateClosed || e.State == StateReset) {
		t.remove(e, emit) // port reuse: a new connection on the same tuple
		e = nil
	}
	if e == nil {
		if len(t.m) >= t.cfg.Max {
			t.Evicted.Add(1)
			t.remove(t.lru.prev, emit)
		}
		e = t.insert(k, srcIsA, p)
		isNew = true
	} else if t.lru.next != e {
		e.unlink()
		t.pushFront(e)
	}
	fromClient = srcIsA == e.clientIsA
	if p.Time.After(e.Last) {
		e.Last = p.Time
	}
	if fromClient {
		e.BytesOut += uint64(p.WireLen)
		e.PktsOut++
		e.ClientMAC = p.SrcMAC
	} else {
		e.BytesIn += uint64(p.WireLen)
		e.PktsIn++
	}
	if p.Proto == decode.ProtoTCP && !p.Fragment {
		e.tcp(p, fromClient)
	}
	return &e.Flow, fromClient, isNew
}

func (t *Table) insert(k key, srcIsA bool, p *decode.Packet) *entry {
	e := t.free
	if e != nil {
		t.free = e.next
		*e = entry{}
	} else {
		e = new(entry)
	}
	e.key, e.ID = k, nextID.Add(1)
	e.Proto, e.VLAN, e.Start, e.Last, e.exported = p.Proto, p.VLAN, p.Time, p.Time, p.Time
	if clientSends(p) {
		e.clientIsA = srcIsA
		e.Client, e.Server, e.ClientPort, e.ServerPort = p.Src, p.Dst, p.SrcPort, p.DstPort
		e.ClientMAC, e.ServerMAC = p.SrcMAC, p.DstMAC
	} else {
		e.clientIsA = !srcIsA
		e.Client, e.Server, e.ClientPort, e.ServerPort = p.Dst, p.Src, p.DstPort, p.SrcPort
		e.ClientMAC, e.ServerMAC = p.DstMAC, p.SrcMAC
	}
	t.m[k] = e
	t.pushFront(e)
	return e
}

func (e *entry) tcp(p *decode.Packet, fromClient bool) {
	next, have, flags := &e.nextIn, &e.haveIn, &e.FlagsIn
	if fromClient {
		next, have, flags = &e.nextOut, &e.haveOut, &e.FlagsOut
	}
	*flags |= p.TCPFlags
	end := p.Seq + uint32(p.PayloadLen)
	if p.TCPFlags&(decode.SYN|decode.FIN) != 0 {
		end++
	}
	if end != p.Seq {
		switch {
		case !*have || p.TCPFlags&decode.SYN != 0 && p.Seq+1 != *next:
			*next, *have = end, true
		case int32(end-*next) > 0:
			*next = end
		case p.PayloadLen != 1: // a one-byte repeat is a keepalive probe
			e.Retrans++
		}
	}
	switch {
	case p.TCPFlags&decode.RST != 0:
		e.State = StateReset
	case e.State == StateReset:
	case e.FlagsOut&e.FlagsIn&decode.FIN != 0:
		e.State = StateClosed
	case (e.FlagsOut|e.FlagsIn)&decode.FIN != 0:
		e.State = StateClosing
	case p.TCPFlags&SYNACK == decode.SYN:
		e.State = StateSynSent
	case p.TCPFlags&SYNACK == SYNACK:
		e.State = StateSynRecv
	default:
		e.State = StateEstablished
	}
}

// Sweep expires idle flows and exports long-running ones.
func (t *Table) Sweep(now time.Time, emit func(Export)) {
	for e := t.lru.prev; e != &t.lru; {
		prev := e.prev
		idle, limit := now.Sub(e.Last), t.cfg.IdleTimeout
		if e.Proto == decode.ProtoTCP {
			limit = t.cfg.TCPIdle
			if e.State == StateClosed || e.State == StateReset {
				limit = closedLinger
			}
		}
		switch {
		case idle >= limit:
			t.remove(e, emit)
		case now.Sub(e.exported) >= t.cfg.ActiveTimeout, e.exports == 0 && now.Sub(e.Start) >= firstExport:
			if e.totals() != e.lastTotals {
				emit(e.export(false))
			}
			e.exported = now
		}
		e = prev
	}
}

// Drain removes every flow.
func (t *Table) Drain(emit func(Export)) {
	for t.lru.prev != &t.lru {
		t.remove(t.lru.prev, emit)
	}
}

// Clear forgets every flow without exporting it.
func (t *Table) Clear() {
	clear(t.m)
	t.lru.prev, t.lru.next, t.free = &t.lru, &t.lru, nil
}

// Each calls fn for flows from most to least recently active until it returns
// false. The pointer must not be retained.
func (t *Table) Each(fn func(*Flow) bool) {
	for e := t.lru.next; e != &t.lru; e = e.next {
		if !fn(&e.Flow) {
			return
		}
	}
}

func (e *entry) totals() [4]uint64 { return [4]uint64{e.BytesOut, e.BytesIn, e.PktsOut, e.PktsIn} }

func (e *entry) export(final bool) Export {
	now, l := e.totals(), e.lastTotals
	x := Export{Flow: e.Flow, DBytesOut: now[0] - l[0], DBytesIn: now[1] - l[1], DPktsOut: now[2] - l[2], DPktsIn: now[3] - l[3], First: e.exports == 0, Final: final}
	x.Ext = nil
	e.lastTotals = now
	e.exports++
	return x
}

func (t *Table) remove(e *entry, emit func(Export)) {
	emit(e.export(true))
	delete(t.m, e.key)
	e.unlink()
	e.Ext = nil
	e.next, t.free = t.free, e
}

func (e *entry) unlink() { e.prev.next, e.next.prev = e.next, e.prev }

func (t *Table) pushFront(e *entry) {
	e.prev, e.next = &t.lru, t.lru.next
	e.prev.next, e.next.prev = e, e
}
