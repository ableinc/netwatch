// Package engine connects capture, flow tracking, discovery, alerts and storage.
package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
)

// ProcLookup attributes flows to local processes.
type ProcLookup interface {
	Kick() // a new flow appeared; look soon
	Lookup(f *flows.Flow) (pid int, process, user string)
}

// NATLookup recovers the client address behind network address translation.
type NATLookup interface {
	Original(proto uint8, client, server netip.AddrPort) (netip.Addr, bool)
}

type noProc struct{}

func (noProc) Kick()                                    {}
func (noProc) Lookup(*flows.Flow) (int, string, string) { return 0, "", "" }

type noNAT struct{}

func (noNAT) Original(uint8, netip.AddrPort, netip.AddrPort) (netip.Addr, bool) {
	return netip.Addr{}, false
}

// Options are the engine's collaborators. Proc, NAT and GeoIP are optional.
type Options struct {
	Config     *config.Config
	Source     capture.Source
	Store      *store.Store
	Replay     bool   // the source is a file: use packet time and never drop
	ReplayFile string // that file, to show the content of flows; optional
	Nets       *discovery.Nets
	Self       []decode.MAC
	Resolvers  []netip.Addr
	Blocklist  *alerts.Blocklist
	GeoIP      *enrich.GeoIP
	Proc       ProcLookup
	NAT        NATLookup
	Log        *slog.Logger
}

const (
	flushInterval  = 2 * time.Second
	flushEntries   = 5000
	retainInterval = time.Hour
	liveScan       = 20000 // most recent flows per shard considered by LiveFlows
	rulesKey       = "alert_rules"
	startedKey     = "first_start"
	countriesKey   = "country_data"
)

// Engine is the running monitor.
type Engine struct {
	opts     Options
	log      *slog.Logger
	nets     *discovery.Nets
	registry *discovery.Registry
	dns      *enrich.DNSCache
	rules    *alerts.Engine
	workers  []*worker
	messages chan message
	writes   chan write
	clears   chan chan<- error
	ended    chan struct{} // closed when Run returns
	inject   chan alerts.Alert
	captures *captureManager
	snaplen  snaplen
	started  time.Time

	stats struct {
		packets, bytes, decodeErrors, queueDrops, panics, writeErrors atomic.Uint64
	}

	subMu sync.Mutex
	subs  map[chan alerts.Alert]bool

	epoch   atomic.Uint64 // counts calls of forget
	clearMu sync.Mutex    // for Clear after Run

	// Owned by the brain goroutine.
	pending *store.Batch
	content int // bytes of content in pending
	now     time.Time
	ticked  time.Time
	reading chan struct{} // limits concurrent reads of recordings
}

// countryData is stored to notice when country data appears or changes source.
type countryData struct {
	Source string    `json:"source"`
	Since  time.Time `json:"since"`
}

// New prepares an engine, restoring state from the store.
func New(ctx context.Context, o Options) (*Engine, error) {
	if o.Proc == nil {
		o.Proc = noProc{}
	}
	if o.NAT == nil {
		o.NAT = noNAT{}
	}
	c := o.Config
	e := &Engine{
		opts: o, log: o.Log, nets: o.Nets, started: time.Now(),
		reading:  make(chan struct{}, 2),
		registry: discovery.NewRegistry(c.Discovery.OfflineAfter, c.Discovery.MaxDevices, o.Self...),
		dns:      enrich.NewDNSCache(c.Enrich.DNSCache),
		messages: make(chan message, 256), writes: make(chan write, 4), clears: make(chan chan<- error), ended: make(chan struct{}), inject: make(chan alerts.Alert, 16),
		subs: map[chan alerts.Alert]bool{}, pending: newBatch(),
	}
	devs, err := o.Store.Devices(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading devices: %w", err)
	}
	e.registry.Load(devs)
	known, err := o.Store.Learned(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading alert history: %w", err)
	}
	rules := alerts.Rules{Disabled: append([]string{}, c.Alerts.Disabled...), CooldownSec: int64(c.Alerts.Cooldown.Seconds()),
		UploadMinBytes: c.Alerts.Upload.MinBytes, UploadFactor: c.Alerts.Upload.Factor}
	if _, err := o.Store.Setting(ctx, rulesKey, &rules); err != nil {
		return nil, fmt.Errorf("loading alert rules: %w", err)
	}
	var started time.Time
	if _, err := o.Store.Setting(ctx, startedKey, &started); err != nil {
		return nil, err
	}
	var countries countryData
	if _, err := o.Store.Setting(ctx, countriesKey, &countries); err != nil {
		return nil, err
	}
	if countries.Source != o.GeoIP.CountrySource() {
		countries.Since = time.Time{}
	}
	ao := alerts.Options{CountriesSince: countries.Since, Rules: rules, Learning: c.Alerts.Learning, Started: started, Resolvers: o.Resolvers, Blocklist: o.Blocklist, Known: known}
	if len(c.Alerts.Resolvers) > 0 {
		ao.Resolvers, ao.FixedResolvers = nil, true
		for _, r := range c.Alerts.Resolvers {
			if a, err := netip.ParseAddr(r); err == nil {
				ao.Resolvers = append(ao.Resolvers, a)
			}
		}
	}
	e.rules = alerts.New(ao)

	n := cmp.Or(c.Capture.Workers, min(runtime.GOMAXPROCS(0), 4))
	if o.Replay {
		n = 1 // keeps results in capture order
	}
	for range n {
		e.workers = append(e.workers, &worker{e: e, in: make(chan *batch, c.Capture.Queue), link: o.Source.LinkType(), touched: map[touchKey]time.Time{}, kept: map[uint64]*kept{},
			table: flows.NewTable(flows.Config{Max: max(c.Flows.Max/n, 1), IdleTimeout: c.Flows.IdleTimeout, TCPIdle: c.Flows.TCPIdle, ActiveTimeout: c.Flows.ActiveTimeout})})
	}
	e.captures = &captureManager{dir: filepath.Join(c.StateDir, "pcap"), cfg: c.Pcap, belongs: e.belongs, link: o.Source.LinkType(), log: o.Log,
		snaplen: func(full bool) { e.snaplen.want(&e.snaplen.recording, full) }}
	e.snaplen.set = func(full bool) {
		s, ok := o.Source.(interface{ SetSnaplen(int) error })
		if !ok {
			return
		}
		n := c.Capture.Snaplen
		if full {
			n = fullSnaplen
		}
		if err := s.SetSnaplen(n); err != nil {
			o.Log.Warn("changing snap length", "err", err)
		}
	}
	return e, nil
}

func newBatch() *store.Batch {
	return &store.Batch{Rollups: map[store.RollupKey]store.Traffic{}, Tops: map[store.TopKey]store.Traffic{}, Dests: map[store.DestKey]store.Contact{}, Lookups: map[store.LookupKey]store.Lookup{}}
}

// Run captures until ctx is cancelled or the source ends, then drains every
// stage in order so nothing already captured is lost.
func (e *Engine) Run(ctx context.Context) error {
	defer close(e.ended)
	var workers, brain, writer sync.WaitGroup
	for _, w := range e.workers {
		workers.Go(w.run)
	}
	brain.Go(e.brain)
	writer.Go(e.writer)

	d := &dispatcher{link: e.opts.Source.LinkType(), workers: e.workers, cur: make([]*batch, len(e.workers)), block: e.opts.Replay, dropped: &e.stats.queueDrops}
	err := e.opts.Source.Run(ctx, d)
	d.close()
	workers.Wait()
	e.captures.close()
	close(e.messages)
	brain.Wait()
	close(e.writes)
	writer.Wait()
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

// Observe feeds evidence from outside the packet path, such as active probes.
func (e *Engine) Observe(ctx context.Context, s discovery.Sighting) {
	select {
	case e.messages <- message{epoch: e.epoch.Load(), now: s.Time, sightings: []discovery.Sighting{s}}:
	case <-ctx.Done():
	}
}

func (e *Engine) brain() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastFlush, lastRetain time.Time
	for {
		e.snaplen.want(&e.snaplen.keeping, e.keeping() != nil)
		select {
		case m, ok := <-e.messages:
			if !ok {
				e.flush()
				return
			}
			e.handle(&m)
			if len(e.pending.Flows)+len(e.pending.Tops)+len(e.pending.Lookups) >= flushEntries || e.content >= contentFlush {
				e.flush()
			}
		case done := <-e.clears:
			e.forget()
			e.writes <- write{clear: done}
		case a := <-e.inject:
			e.pending.Alerts = append(e.pending.Alerts, a)
		case now := <-tick.C:
			if !e.opts.Replay {
				e.advance(now)
			}
			if now.Sub(lastFlush) >= flushInterval || len(e.pending.Alerts) > 0 {
				lastFlush = now
				e.flush()
			}
			if now.Sub(lastRetain) >= retainInterval {
				lastRetain = now
				e.captures.expire(now)
				if !e.opts.Replay {
					e.writes <- write{}
				}
			}
		}
	}
}

func (e *Engine) advance(now time.Time) {
	if !now.After(e.now) {
		return
	}
	first := e.now.IsZero()
	e.now = now
	if first {
		e.rules.Start(now)
	}
	if now.Sub(e.ticked) < time.Second {
		return
	}
	e.ticked = now
	for _, c := range e.registry.Tick(now) {
		e.log.Debug("device offline", "device", c.Device.ID)
	}
}

func (e *Engine) handle(m *message) {
	e.advance(m.now)
	for _, p := range m.prefixes {
		e.nets.Learn(p)
	}
	for _, r := range m.resolvers {
		e.rules.LearnResolver(r)
	}
	if m.epoch != e.epoch.Load() {
		return // from before everything was cleared
	}
	for _, s := range m.sightings {
		for _, c := range e.registry.Observe(s) {
			switch c.Kind {
			case discovery.ChangeNew:
				e.log.Info("new device", "device", c.Device.ID, "vendor", c.Device.Vendor)
			case discovery.ChangeSplit:
				e.log.Info("address belongs to a device behind another", "address", c.IP, "device", c.Device.ID, "relay", c.Other)
				e.rules.Inherit(c.Other, c.Device.ID, false)
				e.pending.Moves = append(e.pending.Moves, store.Move{From: c.Other, To: c.Device.ID, IP: c.IP, Since: c.Since})
			case discovery.ChangeMerged:
				e.log.Info("two entries are the same device", "device", c.Device.ID, "was", c.Other)
				e.rules.Inherit(c.Other, c.Device.ID, true)
				e.pending.Moves = append(e.pending.Moves, store.Move{From: c.Other, To: c.Device.ID})
			}
			e.pending.Alerts = append(e.pending.Alerts, e.rules.Change(c)...)
		}
		if len(e.pending.Moves) > 0 {
			e.flush() // what follows may use the old id for another device
		}
	}
	for i := range m.lookups {
		e.lookup(&m.lookups[i])
	}
	for i := range m.content {
		e.content += len(m.content[i].Data)
	}
	e.pending.Content = append(e.pending.Content, m.content...)
	for i := range m.exports {
		e.flow(&m.exports[i])
	}
}

func (e *Engine) flow(x *flows.Export) {
	r := e.enrich(&x.Flow, !x.Final)
	e.pending.Flows = append(e.pending.Flows, r)
	e.rollup(&r, x)
	remote, external := r.Remote()
	for _, id := range []string{r.ClientDevice, r.ServerDevice} {
		if id == "" || (id == r.ServerDevice && !external) || r.Direction == flows.DirMulticast {
			continue
		}
		dev, ok := e.registry.Get(id)
		if !ok {
			continue
		}
		sent := x.DBytesOut
		if remote == r.Client {
			sent = x.DBytesIn // the device is the server
		}
		e.pending.Alerts = append(e.pending.Alerts, e.rules.Flow(dev, &r, x.First, sent, r.Last)...)
	}
}

func (e *Engine) rollup(r *flows.Record, x *flows.Export) {
	out := store.Traffic{BytesIn: x.DBytesIn, BytesOut: x.DBytesOut, PktsIn: x.DPktsIn, PktsOut: x.DPktsOut}
	if x.First {
		out.Flows = 1
	}
	in := out // the server's point of view
	in.BytesIn, in.BytesOut, in.PktsIn, in.PktsOut = out.BytesOut, out.BytesIn, out.PktsOut, out.PktsIn

	if r.ClientDevice != "" {
		e.count(r.ClientDevice, r, out, r.Server)
		if r.Direction != flows.DirMulticast {
			k := store.DestKey{Device: r.ClientDevice, Dest: cmp.Or(r.Domain, r.Server.String())}
			c, ok := e.pending.Dests[k]
			if !ok {
				c.First = r.Start
			}
			c.Last = r.Last
			if r.Country != "" || r.ASOrg != "" {
				c.Country, c.ASOrg = r.Country, r.ASOrg
			}
			e.pending.Dests[k] = c
		}
	}
	if r.ServerDevice != "" && r.ServerDevice != r.ClientDevice {
		e.count(r.ServerDevice, r, in, r.Client)
	}
	switch r.Direction {
	case flows.DirOut:
		e.count(store.Network, r, out, r.Server)
	case flows.DirIn:
		e.count(store.Network, r, in, r.Client)
	}
}

func (e *Engine) count(device string, r *flows.Record, t store.Traffic, peer netip.Addr) {
	ts := r.Last.Unix()
	for _, b := range []struct {
		gran byte
		secs int64
	}{{'m', 60}, {'h', 3600}, {'d', 86400}} {
		k := store.RollupKey{Device: device, Gran: b.gran, TS: ts - ts%b.secs}
		e.pending.Rollups[k] = add(e.pending.Rollups[k], t)
	}
	hour := ts - ts%3600
	for kind, key := range map[string]string{"app": r.App, "dest": peer.String(), "domain": r.Domain, "country": r.Country} {
		if key != "" {
			k := store.TopKey{Device: device, Kind: kind, Key: key, Hour: hour}
			e.pending.Tops[k] = add(e.pending.Tops[k], t)
		}
	}
}

func add(a, b store.Traffic) store.Traffic {
	return store.Traffic{BytesIn: a.BytesIn + b.BytesIn, BytesOut: a.BytesOut + b.BytesOut, PktsIn: a.PktsIn + b.PktsIn, PktsOut: a.PktsOut + b.PktsOut, Flows: a.Flows + b.Flows}
}

// enrich turns a flow into a record. It is safe for concurrent use.
func (e *Engine) enrich(f *flows.Flow, active bool) flows.Record {
	r := flows.Record{Flow: *f, Transport: flows.ProtoName(f.Proto), Active: active}
	r.Ext = nil
	clientLocal, serverLocal := e.nets.IsLocal(f.Client), e.nets.IsLocal(f.Server)
	client := f.Client
	if orig, ok := e.opts.NAT.Original(f.Proto, netip.AddrPortFrom(f.Client, f.ClientPort), netip.AddrPortFrom(f.Server, f.ServerPort)); ok && orig != f.Client {
		r.NATClient, client, clientLocal = orig, orig, true
	}
	if f.Client.IsUnspecified() { // DHCP before an address is assigned
		clientLocal = true
	}
	if clientLocal {
		r.ClientDevice = e.registry.Resolve(client, f.ClientMAC, !r.NATClient.IsValid() && (f.Client.IsUnspecified() || e.nets.IsOnLink(f.Client)))
	}
	multicast := f.Server.IsMulticast() || f.Server == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || f.ServerMAC.IsMulticast()
	if serverLocal && !multicast {
		r.ServerDevice = e.registry.Resolve(f.Server, f.ServerMAC, e.nets.IsOnLink(f.Server))
	}
	switch {
	case multicast:
		r.Direction = flows.DirMulticast
	case clientLocal && serverLocal:
		r.Direction = flows.DirInternal
	case clientLocal:
		r.Direction = flows.DirOut
	case serverLocal:
		r.Direction = flows.DirIn
	default:
		r.Direction = flows.DirTransit
	}
	if r.Domain == "" && !multicast {
		if name := e.dns.Lookup(client, f.Server, f.Last); name != "" {
			r.Domain, r.DomainSrc = name, "dns"
		}
	}
	if remote, ok := r.Remote(); ok {
		l := e.opts.GeoIP.Lookup(remote)
		r.Country, r.ASN, r.ASOrg = l.Country, l.ASN, l.ASOrg
	}
	r.PID, r.Process, r.User = e.opts.Proc.Lookup(f)
	return r
}

func (e *Engine) flush() {
	e.pending.Devices = e.registry.TakeDirty()
	e.pending.Learned = e.rules.TakeLearned()
	if e.pending.Empty() {
		return
	}
	e.writes <- write{batch: e.pending}
	e.pending, e.content = newBatch(), 0
}

// writer is the only goroutine that writes monitoring data. It finishes queued
// batches during shutdown, so it does not take the run context.
func (e *Engine) writer() {
	ctx := context.Background()
	saved := false
	limit, added := e.opts.Config.Plaintext, int64(0)
	trim := func() {
		added = 0
		if err := e.opts.Store.TrimContent(ctx, time.Now(), limit); err != nil {
			e.log.Error("deleting old content failed", "err", err)
		}
	}
	for w := range e.writes {
		b := w.batch
		if w.clear != nil {
			_ = e.clearStore(ctx, w.clear)
			saved = false
			continue
		}
		if b == nil {
			if err := e.opts.Store.Retain(ctx, time.Now(), e.opts.Config.Storage); err != nil {
				e.log.Error("retention failed", "err", err)
			}
			trim()
			continue
		}
		if s := e.rules.Started(); !saved && !s.IsZero() {
			saved = cmp.Or(e.opts.Store.PutSetting(ctx, startedKey, s),
				e.opts.Store.PutSetting(ctx, countriesKey, countryData{e.opts.GeoIP.CountrySource(), e.rules.CountriesSince()})) == nil
		}
		if err := e.opts.Store.Write(ctx, b); err != nil {
			e.stats.writeErrors.Add(1)
			e.log.Error("writing to the database", "err", err)
			continue
		}
		for i := range b.Content {
			added += int64(len(b.Content[i].Data))
		}
		if added > limit.MaxBytes/20 {
			trim()
		}
		for _, a := range b.Alerts {
			e.log.Info("alert", "kind", a.Kind, "severity", a.Severity, "title", a.Title)
			e.publish(a)
		}
	}
}

func (e *Engine) publish(a alerts.Alert) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	for ch := range e.subs {
		select {
		case ch <- a:
		default: // a slow subscriber reloads the list from the store
		}
	}
}

// Subscribe returns a channel of new alerts and a function to end it.
func (e *Engine) Subscribe() (<-chan alerts.Alert, func()) {
	ch := make(chan alerts.Alert, 32)
	e.subMu.Lock()
	e.subs[ch] = true
	e.subMu.Unlock()
	return ch, func() {
		e.subMu.Lock()
		delete(e.subs, ch)
		e.subMu.Unlock()
	}
}

// Registry returns the device inventory.
func (e *Engine) Registry() *discovery.Registry { return e.registry }

// Store returns the database.
func (e *Engine) Store() *store.Store { return e.opts.Store }

// Config returns the configuration.
func (e *Engine) Config() *config.Config { return e.opts.Config }

// LiveFlows returns tracked flows matching the filter, most recent first.
func (e *Engine) LiveFlows(filter flows.Filter, limit int) []flows.Record {
	var snap []flows.Flow
	for _, w := range e.workers {
		n := 0
		w.mu.Lock()
		w.table.Each(func(f *flows.Flow) bool {
			snap = append(snap, *f)
			n++
			return n < liveScan
		})
		w.mu.Unlock()
	}
	slices.SortFunc(snap, func(a, b flows.Flow) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(b.ID, a.ID)) })
	out := []flows.Record{}
	for i := range snap {
		if r := e.enrich(&snap[i], true); filter.Match(&r) {
			if out = append(out, r); len(out) == limit {
				break
			}
		}
	}
	return out
}

// Location looks up an address outside the local network.
func (e *Engine) Location(a netip.Addr) enrich.Location {
	if e.nets.IsLocal(a) {
		return enrich.Location{}
	}
	return e.opts.GeoIP.Lookup(a)
}

// GeoSources describes the location data in use.
func (e *Engine) GeoSources() map[string]enrich.GeoSource { return e.opts.GeoIP.Sources() }

// Rules returns the active alert rules.
func (e *Engine) Rules() alerts.Rules { return e.rules.Rules() }

// SetRules validates, applies and saves alert rules.
func (e *Engine) SetRules(ctx context.Context, r alerts.Rules) error {
	for _, d := range r.Disabled {
		if !config.ValidAlertKind(d) {
			return fmt.Errorf("unknown alert rule %q", d)
		}
	}
	if r.CooldownSec < 0 || r.CooldownSec > 30*86400 || r.UploadMinBytes <= 0 || r.UploadFactor < 1 {
		return errors.New("cooldown must be 0 to 30 days, the upload threshold positive and the factor at least 1")
	}
	if err := e.opts.Store.PutSetting(ctx, rulesKey, r); err != nil {
		return err
	}
	e.rules.SetRules(r)
	return nil
}

// StartCapture begins an opt-in payload capture of one device.
func (e *Engine) StartCapture(device string, d time.Duration) (Capture, error) {
	dev, ok := e.registry.Get(device)
	if !ok {
		return Capture{}, discovery.ErrNotFound
	}
	device = dev.ID
	c, err := e.captures.start(device, d)
	if err != nil {
		return c, err
	}
	e.raise(alerts.Alert{Time: time.Now(), Kind: "payload_capture", Severity: alerts.Warning, Device: device,
		Title: "Payload capture started for " + dev.DisplayName(), Detail: fmt.Sprintf("Full packet contents are written to %s for %s.", c.File, d)})
	return c, nil
}

// belongs reports whether a device sent or received a packet. A MAC alone does
// not tell: a relay must not be recorded along with the devices behind it.
func (e *Engine) belongs(id string, p *decode.Packet) bool {
	id = e.registry.Current(id) // it may be merged into another during the recording
	src, dst := p.Src, p.Dst
	if p.EtherType == decode.EtherARP {
		src, dst = p.ARP.SenderIP, p.ARP.TargetIP
	}
	is := func(ip netip.Addr, mac decode.MAC) bool {
		if mac.IsZero() || mac.IsMulticast() {
			return false
		}
		if !ip.IsValid() || !e.nets.IsOnLink(ip) {
			return mac.String() == id
		}
		return e.registry.Resolve(ip, mac, true) == id
	}
	return is(src, p.SrcMAC) || is(dst, p.DstMAC)
}

// StopCapture ends a running payload capture.
func (e *Engine) StopCapture(id string) bool { return e.captures.stop(id) }

// Captures lists payload captures.
func (e *Engine) Captures() []Capture { return e.captures.list() }

// CapturePath returns the file of a finished capture.
func (e *Engine) CapturePath(id string) (string, bool) { return e.captures.path(id) }

// Status is a snapshot of the engine's health.
type Status struct {
	Mode          string    `json:"mode"`
	Interface     string    `json:"interface"`
	Replay        bool      `json:"replay,omitzero"`
	Started       time.Time `json:"started"`
	Packets       uint64    `json:"packets"`
	Bytes         uint64    `json:"bytes"`
	KernelDrops   uint64    `json:"kernel_drops"`
	QueueDrops    uint64    `json:"queue_drops"`
	DecodeErrors  uint64    `json:"decode_errors"`
	ParserPanics  uint64    `json:"parser_panics"`
	WriteErrors   uint64    `json:"write_errors"`
	Flows         int       `json:"flows"`
	FlowsEvicted  uint64    `json:"flows_evicted"`
	Devices       int       `json:"devices"`
	DevicesOnline int       `json:"devices_online"`
	DevicesDenied uint64    `json:"devices_denied"`
	DNSCache      int       `json:"dns_cache"`
	LocalNets     []string  `json:"local_nets"`
	Capturing     []Capture `json:"capturing"`

	Plaintext *Plaintext `json:"plaintext,omitzero"` // nil if it cannot be kept
}

// Status returns current counters.
func (e *Engine) Status() Status {
	s := Status{Mode: e.opts.Config.Mode, Interface: e.opts.Config.Interface, Replay: e.opts.Replay, Started: e.started,
		Packets: e.stats.packets.Load(), Bytes: e.stats.bytes.Load(), KernelDrops: e.opts.Source.Stats().Dropped, QueueDrops: e.stats.queueDrops.Load(),
		DecodeErrors: e.stats.decodeErrors.Load(), ParserPanics: e.stats.panics.Load(), WriteErrors: e.stats.writeErrors.Load(), DNSCache: e.dns.Len(),
		LocalNets: []string{}, Capturing: []Capture{}, Plaintext: e.plaintext()}
	s.Devices, s.DevicesOnline, s.DevicesDenied = e.registry.Counts()
	for _, w := range e.workers {
		w.mu.Lock()
		s.Flows += w.table.Len()
		w.mu.Unlock()
		s.FlowsEvicted += w.table.Evicted.Load()
	}
	for _, p := range e.nets.Local() {
		s.LocalNets = append(s.LocalNets, p.String())
	}
	for _, r := range e.captures.running() {
		s.Capturing = append(s.Capturing, r.snapshot())
	}
	return s
}
