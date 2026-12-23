package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
)

const (
	batchBytes    = 256 << 10
	batchPackets  = 256
	touchInterval = 10 * time.Second // how often traffic refreshes a device
	maxTouched    = 8192
)

type meta struct {
	off, n, wire int
	time         time.Time
	vlan         uint16
}

type batch struct {
	buf  []byte
	pkts []meta
}

var batchPool = sync.Pool{New: func() any {
	return &batch{buf: make([]byte, 0, batchBytes), pkts: make([]meta, 0, batchPackets)}
}}

func (b *batch) release() {
	b.buf, b.pkts = b.buf[:0], b.pkts[:0]
	batchPool.Put(b)
}

// dispatcher spreads frames over workers by flow. It implements capture.Handler.
type dispatcher struct {
	link    decode.LinkType
	workers []*worker
	cur     []*batch
	block   bool // wait for workers instead of dropping (replay)
	dropped *atomic.Uint64
}

func (d *dispatcher) Frame(f capture.Frame) {
	i := 0
	if len(d.workers) > 1 {
		i = int(decode.ShardHash(f.Data, d.link) % uint32(len(d.workers)))
	}
	b := d.cur[i]
	if b != nil && (len(b.pkts) == batchPackets || len(b.buf)+len(f.Data) > cap(b.buf) ||
		d.block && f.Time.Sub(b.pkts[0].time) >= time.Second) { // keep replay time fine-grained
		d.send(i)
		b = nil
	}
	if b == nil {
		b = batchPool.Get().(*batch)
		d.cur[i] = b
	}
	b.pkts = append(b.pkts, meta{len(b.buf), len(f.Data), f.WireLen, f.Time, f.VLAN})
	b.buf = append(b.buf, f.Data...)
}

func (d *dispatcher) Flush() {
	for i, b := range d.cur {
		if b != nil {
			d.send(i)
		}
	}
}

func (d *dispatcher) send(i int) {
	b := d.cur[i]
	d.cur[i] = nil
	if d.block {
		d.workers[i].in <- b
		return
	}
	select {
	case d.workers[i].in <- b:
	default:
		d.dropped.Add(uint64(len(b.pkts)))
		b.release()
	}
}

func (d *dispatcher) close() {
	d.Flush()
	for _, w := range d.workers {
		close(w.in)
	}
}

// message carries what a worker learned from one batch to the brain.
type message struct {
	epoch     uint64 // see Engine.forget
	now       time.Time
	sightings []discovery.Sighting
	exports   []flows.Export
	resolvers []netip.Addr
	prefixes  []netip.Prefix
	content   []store.Packet
	lookups   []lookup
}

func (m *message) empty() bool {
	return len(m.sightings)+len(m.exports)+len(m.resolvers)+len(m.prefixes)+len(m.content)+len(m.lookups) == 0
}

type touchKey struct {
	mac decode.MAC
	ip  netip.Addr
}

// worker owns one flow table shard.
type worker struct {
	e       *Engine
	in      chan *batch
	link    decode.LinkType
	touched map[touchKey]time.Time
	msg     message
	pkt     decode.Packet
	sweep   time.Time

	mu      sync.Mutex // guards what follows
	table   *flows.Table
	kept    map[uint64]*kept // by flow; see keep.go
	waiting int              // bytes held in kept
	epoch   uint64           // see Engine.forget
}

func (w *worker) run() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case b, ok := <-w.in:
			if !ok {
				w.lock()
				w.table.Drain(w.export)
				w.mu.Unlock()
				w.flush()
				return
			}
			w.batch(b)
		case now := <-tick.C:
			if w.e.opts.Replay {
				continue // replay time comes from packets only
			}
			w.lock()
			w.table.Sweep(now, w.export)
			w.mu.Unlock()
			w.flush()
		}
	}
}

// lock precedes everything that adds to msg, which is empty at that point.
func (w *worker) lock() {
	w.mu.Lock()
	w.msg.epoch = w.epoch
}

func (w *worker) batch(b *batch) {
	w.lock()
	for _, m := range b.pkts {
		w.packet(b.buf[m.off:m.off+m.n], m)
	}
	w.mu.Unlock()
	b.release()
	w.flush()
}

// flush hands results to the brain. It must be called without holding mu, as
// it blocks while the brain is busy.
func (w *worker) flush() {
	if !w.msg.empty() {
		w.e.messages <- w.msg
		w.msg = message{now: w.msg.now}
	}
}

func (w *worker) export(x flows.Export) {
	w.msg.exports = append(w.msg.exports, x)
	if x.Final {
		w.unkeep(x.ID)
	}
}

func (w *worker) sight(s discovery.Sighting) { w.msg.sightings = append(w.msg.sightings, s) }

func (w *worker) packet(data []byte, m meta) {
	// The parsers are written not to panic. If one does anyway, losing a
	// packet is better than losing the monitor.
	defer func() {
		if r := recover(); r != nil {
			if w.e.stats.panics.Add(1) == 1 {
				w.e.log.Error("packet parser panicked; please report this", "panic", r)
			}
		}
	}()
	w.e.stats.packets.Add(1)
	w.e.stats.bytes.Add(uint64(m.wire))
	if m.time.After(w.msg.now) {
		w.msg.now = m.time
	}
	p := &w.pkt
	p.Time, p.WireLen, p.VLAN = m.time, m.wire, m.vlan
	err := decode.Decode(data, w.link, p)
	if caps := w.e.captures.active.Load(); caps != nil {
		for _, c := range *caps {
			c.offer(p, data)
		}
	}
	if err != nil {
		w.e.stats.decodeErrors.Add(1)
		return
	}
	w.touch(p)

	var dns *decode.DNSMessage
	if p.Proto == decode.ProtoUDP && (p.SrcPort == 53 || p.SrcPort == 5353 || p.SrcPort == 5355) {
		dns, _ = decode.ParseDNS(p.Payload)
	} else if p.Proto == decode.ProtoTCP && p.SrcPort == 53 && len(p.Payload) > 2 {
		dns, _ = decode.ParseDNS(p.Payload[2:])
	}
	if dns != nil && p.SrcPort == 53 {
		w.e.dns.Add(p.Dst, dns, p.Time)
	}
	if discovery.Extract(p, w.e.nets, dns, w.sight) {
		w.infrastructure(p)
	}
	if !p.IsIP() {
		return
	}
	f, fromClient, isNew := w.table.Update(p, w.export)
	// Without a query from the client, anyone could make up lookups.
	if dns != nil && p.SrcPort == 53 && !fromClient && f.PktsOut > 0 && w.e.opts.Config.Enrich.DNSLookups {
		if l, ok := newLookup(p, dns); ok {
			w.msg.lookups = append(w.msg.lookups, l)
		}
	}
	if isNew {
		enrich.Start(f)
		w.e.opts.Proc.Kick()
	}
	if !p.Fragment {
		enrich.Inspect(f, p, fromClient)
		w.keep(f, p, fromClient)
	}
	if w.e.opts.Replay && p.Time.Sub(w.sweep) >= time.Second {
		w.sweep = p.Time
		w.table.Sweep(p.Time, w.export)
	}
}

// infrastructure picks up resolvers and prefixes the network advertises.
func (w *worker) infrastructure(p *decode.Packet) {
	switch {
	case p.Proto == decode.ProtoUDP && p.SrcPort == 67:
		if d, _ := decode.ParseDHCP(p.Payload); d != nil && !d.FromClient {
			w.msg.resolvers = append(w.msg.resolvers, d.DNSServers...)
		}
	case p.Proto == decode.ProtoICMPv6 && p.ICMPType == 134:
		if n := decode.ParseNDP(p); n != nil {
			w.msg.prefixes = append(w.msg.prefixes, n.Prefixes...)
		}
	}
}

// touch reports the sender of ordinary traffic every so often.
func (w *worker) touch(p *decode.Packet) {
	k := touchKey{mac: p.SrcMAC}
	routed := false
	if p.IsIP() {
		if w.e.nets.IsOnLink(p.Src) {
			k.ip = p.Src
		} else if routed = w.e.nets.IsLocal(p.Src); routed {
			k.ip = p.Src
		}
	}
	if last, ok := w.touched[k]; ok && p.Time.Sub(last) < touchInterval {
		return
	}
	if len(w.touched) >= maxTouched {
		clear(w.touched)
	}
	w.touched[k] = p.Time
	s := discovery.Sighting{Time: p.Time, Source: "traffic", MAC: p.SrcMAC, IP: k.ip}
	if routed { // the frame's MAC is a router's, not the sender's
		w.sight(discovery.Sighting{Time: p.Time, Source: "traffic", IP: k.ip})
		s.IP = netip.Addr{}
	}
	w.sight(s)
}
