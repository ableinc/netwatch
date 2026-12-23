package engine

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/content"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
)

const (
	maxWaiting     = 8 << 20 // per worker, of flows not yet known to be plaintext
	maxKeptPackets = 4096    // per flow
	contentFlush   = 4 << 20 // bytes that are written without waiting for flushInterval
)

// ErrPlaintextDisabled is returned when plaintext cannot be kept.
var ErrPlaintextDisabled = errors.New("keeping plaintext is disabled (plaintext.enabled), or a file is being read")

// kept is what a worker knows about keeping the content of one flow.
type kept struct {
	devices *[]string // the setting that skip was decided for
	skip    bool
	full    bool
	size    int
	count   int            // packets handed over
	packets []store.Packet // until the flow turns out to be plaintext
	waiting int            // bytes in packets
	mask    enrich.Masker
}

// keeping returns the devices whose plaintext is kept, or nil.
func (e *Engine) keeping() *[]string {
	if e.opts.Replay || !e.opts.Config.Plaintext.Enabled {
		return nil
	}
	return e.registry.Keeping()
}

// keeps reports whether plaintext of a device that sent or receives p is kept.
func (e *Engine) keeps(p *decode.Packet, devices []string) bool {
	is := func(ip netip.Addr, mac decode.MAC) bool {
		return !ip.IsMulticast() && e.nets.IsLocal(ip) && slices.Contains(devices, e.registry.Resolve(ip, mac, e.nets.IsOnLink(ip)))
	}
	return is(p.Src, p.SrcMAC) || is(p.Dst, p.DstMAC)
}

// keep hands the start of a plaintext flow to the brain if one of its devices
// asks for that. It follows enrich.Inspect, which finds out what is plaintext.
func (w *worker) keep(f *flows.Flow, p *decode.Packet, fromClient bool) {
	devices := w.e.keeping()
	if devices == nil {
		if len(w.kept) > 0 {
			clear(w.kept)
			w.waiting = 0
		}
		return
	}
	k := w.kept[f.ID]
	if k == nil {
		k = &kept{}
		w.kept[f.ID] = k
	}
	if k.devices != devices {
		k.devices = devices
		k.skip = k.full || p.Proto != decode.ProtoTCP && p.Proto != decode.ProtoUDP || !w.e.keeps(p, *devices)
	}
	// A flow that is still unknown when its inspection ends stays unknown.
	k.skip = k.skip || f.Encrypted == flows.EncYes || f.Encrypted == flows.EncUnknown && f.Ext == nil
	if k.skip {
		w.discard(k)
		return
	}
	syn := p.Proto == decode.ProtoTCP && p.TCPFlags&decode.SYN != 0
	if p.PayloadLen == 0 && !syn {
		return
	}
	data := slices.Clone(p.Payload[:min(len(p.Payload), w.e.opts.Config.Plaintext.FlowBytes-k.size)])
	k.size += len(data)
	k.packets = append(k.packets, store.Packet{Flow: f.ID, Packet: content.Packet{Time: p.Time, FromClient: fromClient, TCP: p.Proto == decode.ProtoTCP, SYN: syn,
		Seq: p.Seq, Data: data, Len: max(p.PayloadLen, len(p.Payload))}})
	k.waiting += len(data)
	w.waiting += len(data)
	if f.Encrypted == flows.EncUnknown {
		if k.skip = w.waiting > maxWaiting; k.skip {
			w.discard(k)
		}
		return
	}
	for i := range k.packets {
		k.mask.Mask(k.packets[i].Data, f.App, k.packets[i].FromClient)
	}
	k.count += len(k.packets)
	if k.full = k.size >= w.e.opts.Config.Plaintext.FlowBytes || k.count >= maxKeptPackets; k.full {
		k.skip, k.packets[len(k.packets)-1].Last = true, true
	}
	w.msg.content = append(w.msg.content, k.packets...)
	w.discard(k)
}

func (w *worker) discard(k *kept) {
	w.waiting -= k.waiting
	k.packets, k.waiting = nil, 0
}

// unkeep forgets a flow that left the table.
func (w *worker) unkeep(id uint64) {
	if k := w.kept[id]; k != nil {
		w.discard(k)
		delete(w.kept, id)
	}
}

// EditDevice applies user edits to a device.
func (e *Engine) EditDevice(id string, m discovery.Meta) (discovery.Device, error) {
	on := m.KeepContent != nil && *m.KeepContent
	if on && (e.opts.Replay || !e.opts.Config.Plaintext.Enabled) {
		return discovery.Device{}, ErrPlaintextDisabled
	}
	old, _ := e.registry.Get(id)
	d, err := e.registry.Edit(id, m)
	if err == nil && on && !old.KeepContent {
		e.raise(alerts.Alert{Time: time.Now(), Kind: "payload_capture", Severity: alerts.Warning, Device: d.ID,
			Title: "Plaintext of " + d.DisplayName() + " is kept from now on", Detail: "The start of its unencrypted flows is stored until this is turned off on its page."})
	}
	return d, err
}

// raise adds an alert that does not come from the rules.
func (e *Engine) raise(a alerts.Alert) {
	select {
	case e.inject <- a:
	default:
	}
}

// snaplen captures packets in full while anything needs their content.
type snaplen struct {
	set func(full bool)

	mu                 sync.Mutex
	full               bool
	recording, keeping bool
}

func (s *snaplen) want(use *bool, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*use = on
	if full := s.recording || s.keeping; full != s.full {
		s.full = full
		s.set(full)
	}
}

// Plaintext describes the plaintext that is being kept.
type Plaintext struct {
	Devices   []string `json:"devices"`
	FlowBytes int      `json:"flow_bytes"`
	Seconds   int64    `json:"seconds"`
}

func (e *Engine) plaintext() *Plaintext {
	c := e.opts.Config.Plaintext
	if e.opts.Replay || !c.Enabled {
		return nil
	}
	p := &Plaintext{Devices: []string{}, FlowBytes: c.FlowBytes, Seconds: int64(c.Keep.Seconds())}
	if d := e.keeping(); d != nil {
		p.Devices = *d
	}
	return p
}
