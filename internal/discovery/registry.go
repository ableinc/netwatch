package discovery

import (
	"cmp"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// Sighting is one piece of evidence about a device.
type Sighting struct {
	Time   time.Time
	Source string // arp, ndp, dhcp, mdns, ssdp, netbios, llmnr or traffic
	MAC    decode.MAC
	IP     netip.Addr // must be a local address, or invalid

	Name        string
	VendorClass string
	DHCPParams  string
	Services    []string
	Model       string
	Server      string
	Router      bool

	Aliases []netip.Addr // other addresses the sender gave under its own name

	// From DHCP clients:
	Via     decode.MAC // sender of the frame, if it is not the client itself
	Lease   netip.Addr // address requested or renewed; the server may refuse it
	Refused bool       // the server refused the request
}

// authoritative sources state an address binding explicitly, unlike traffic
// that may have been forwarded by a router.
func (s *Sighting) authoritative() bool {
	return s.Source == "arp" || s.Source == "ndp" || s.Source == "dhcp"
}

// Change kinds.
const (
	ChangeNew     = "new"
	ChangeAddr    = "address" // device uses an IPv4 address it never had
	ChangeMoved   = "moved"   // address now belongs to a different device
	ChangeOnline  = "online"
	ChangeOffline = "offline"
	ChangeSplit   = "split"  // address credited to a relay turned out to belong to a device behind it
	ChangeMerged  = "merged" // two entries turned out to be one device
)

// Change reports something noteworthy about the inventory.
type Change struct {
	Kind   string
	Time   time.Time
	Device Device
	IP     netip.Addr
	Other  string    // previous owner for ChangeMoved and ChangeSplit, the id that is gone for ChangeMerged
	Since  time.Time // for ChangeSplit, when the address was first seen
	Relay  string    // name of the relay a new device is behind
}

// ErrNotFound is returned for unknown device ids.
var ErrNotFound = errors.New("device not found")

// Registry is the in-memory inventory. It is safe for concurrent use.
type Registry struct {
	offlineAfter time.Duration
	max          int
	self         map[decode.MAC]bool

	mu     sync.RWMutex
	byID   map[string]*Device
	byIP   map[netip.Addr]string
	dirty  map[string]bool
	denied uint64

	keeping atomic.Pointer[[]string] // see Keeping

	// See relay.go. Keys hold the id of the MAC that sends the frames.
	behind map[relayed]string // devices behind relays
	claims map[relayed]claim  // addresses requested over DHCP
	seen   map[string]map[netip.Addr]*evidence
	nSeen  int
}

// NewRegistry returns an empty registry. self lists the MACs of this host.
func NewRegistry(offlineAfter time.Duration, maxDevices int, self ...decode.MAC) *Registry {
	r := &Registry{offlineAfter: offlineAfter, max: maxDevices, self: map[decode.MAC]bool{},
		byID: map[string]*Device{}, byIP: map[netip.Addr]string{}, dirty: map[string]bool{},
		behind: map[relayed]string{}, claims: map[relayed]claim{}, seen: map[string]map[netip.Addr]*evidence{}}
	for _, m := range self {
		r.self[m] = true
	}
	return r
}

// Load restores stored devices. They start offline until seen again.
func (r *Registry) Load(devs []Device) {
	r.mu.Lock()
	defer r.mu.Unlock()
	slices.SortFunc(devs, func(a, b Device) int { return a.LastSeen.Compare(b.LastSeen) })
	for _, d := range devs {
		c := d.clone()
		c.Online = false
		if m, err := decode.ParseMAC(c.MAC); err == nil {
			c.Vendor, c.Self = Vendor(m), r.self[m]
		}
		c.refresh()
		r.byID[c.ID] = &c
		for _, a := range c.Addrs { // the most recently seen device wins
			r.byIP[a.IP] = c.ID
			if c.Via != "" {
				r.behind[relayed{c.Via, a.IP}] = c.ID
			}
		}
	}
	r.setKeeping()
}

// Clear forgets every device, including what the user wrote about it.
func (r *Registry) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.byID)
	clear(r.byIP)
	clear(r.dirty)
	clear(r.behind)
	clear(r.claims)
	clear(r.seen)
	r.nSeen = 0
	r.setKeeping()
}

// Keeping returns the ids of the devices whose plaintext is to be kept, or nil if
// there are none. Every change of the setting results in a new pointer.
func (r *Registry) Keeping() *[]string { return r.keeping.Load() }

// setKeeping must follow every change of a device's KeepContent.
func (r *Registry) setKeeping() {
	var ids []string
	for id, d := range r.byID {
		if d.KeepContent {
			ids = append(ids, id)
		}
	}
	if slices.Sort(ids); ids == nil {
		r.keeping.Store(nil)
		return
	}
	r.keeping.Store(&ids)
}

// Observe merges a sighting and returns the resulting changes.
func (r *Registry) Observe(s Sighting) []Change {
	if s.MAC.IsMulticast() || (s.MAC.IsZero() && !s.IP.IsValid()) {
		return nil
	}
	if s.IP.IsValid() && (s.IP.IsUnspecified() || s.IP.IsMulticast()) {
		s.IP = netip.Addr{}
	}
	if s.MAC.IsZero() && !s.IP.IsValid() {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.Refused {
		maps.DeleteFunc(r.claims, func(_ relayed, c claim) bool { return c.id == s.MAC.String() })
		return nil
	}
	id, own, changes := r.identify(&s)
	d, isNew := r.byID[id], false
	if d == nil {
		if d = r.add(id, s.Time); d == nil {
			return changes
		}
		isNew = true
	}
	if frame := s.MAC.String(); !s.MAC.IsZero() && s.Source != "dhcp" {
		if d.Via = ""; id != frame { // whatever arrives through a relay shows that it is there too
			d.Via = frame
			if x := r.byID[frame]; x != nil {
				changes = append(changes, r.alive(x, s.Time)...)
			}
		}
	} else if s.Source == "dhcp" {
		changes = append(changes, r.lease(d, &s)...)
	}
	changes = append(changes, r.alive(d, s.Time)...)
	if s.IP.IsValid() {
		changes = append(changes, r.bind(d, &s, isNew)...)
		if i := d.addr(s.IP); own && i >= 0 {
			d.Addrs[i].Own = true
		}
	}
	d.merge(&s)
	changes = append(changes, r.corroborate(d, &s)...)
	d.refresh()
	if isNew {
		c := Change{Kind: ChangeNew, Time: s.Time}
		if x := r.byID[d.Via]; x != nil {
			c.Relay = x.DisplayName()
		} else {
			c.Relay = d.Via
		}
		changes = append([]Change{c}, changes...)
	}
	for i := range changes {
		if changes[i].Device.ID == "" {
			changes[i].Device = d.clone()
		}
	}
	return changes
}

// add creates a device, unless the inventory is full.
func (r *Registry) add(id string, t time.Time) *Device {
	if len(r.byID) >= r.max && !r.evict() {
		r.denied++
		return nil
	}
	d := &Device{ID: id, FirstSeen: t, LastSeen: t, Online: true}
	if m, err := decode.ParseMAC(id); err == nil {
		d.MAC, d.Vendor, d.RandomMAC, d.Self = id, Vendor(m), m.IsLocal(), r.self[m]
	}
	r.byID[id] = d
	r.dirty[id] = true
	return d
}

// alive notes that d was heard from at t.
func (r *Registry) alive(d *Device, t time.Time) []Change {
	r.dirty[d.ID] = true
	if t.After(d.LastSeen) {
		d.LastSeen = t
	}
	if d.Online {
		return nil
	}
	d.Online = true
	return []Change{{Kind: ChangeOnline, Time: t, Device: d.clone()}}
}

func (d *Device) addr(ip netip.Addr) int {
	return slices.IndexFunc(d.Addrs, func(a Addr) bool { return a.IP == ip })
}

// attach gives d an address nobody else holds.
func (r *Registry) attach(d *Device, a Addr) {
	if len(d.Addrs) >= maxAddrs { // IPv6 privacy addresses pile up; drop the stalest
		i := 0
		for j, b := range d.Addrs {
			if b.Last.Before(d.Addrs[i].Last) {
				i = j
			}
		}
		r.detach(d, d.Addrs[i].IP)
	}
	d.Addrs = append(d.Addrs, a)
	r.byIP[a.IP] = d.ID
	if d.Via != "" {
		r.behind[relayed{d.Via, a.IP}] = d.ID
	}
}

func (r *Registry) detach(d *Device, ip netip.Addr) {
	d.Addrs = slices.DeleteFunc(d.Addrs, func(a Addr) bool { return a.IP == ip })
	r.dirty[d.ID] = true
	if r.byIP[ip] == d.ID {
		delete(r.byIP, ip)
	}
	// d may have used the address through several relays.
	maps.DeleteFunc(r.behind, func(k relayed, id string) bool { return k.ip == ip && id == d.ID })
}

func (r *Registry) remove(d *Device) {
	for _, a := range slices.Clone(d.Addrs) {
		r.detach(d, a.IP)
	}
	r.forget(d.ID)
	maps.DeleteFunc(r.behind, func(_ relayed, id string) bool { return id == d.ID })
	maps.DeleteFunc(r.claims, func(k relayed, c claim) bool { return k.mac == d.ID || c.id == d.ID })
	delete(r.byID, d.ID)
	delete(r.dirty, d.ID)
}

func (r *Registry) bind(d *Device, s *Sighting, isNew bool) []Change {
	var changes []Change
	if owner := r.byIP[s.IP]; owner != d.ID {
		if owner != "" && !s.authoritative() {
			return nil // forwarded traffic must not steal an address
		}
		if o := r.byID[owner]; o != nil {
			r.detach(o, s.IP)
			if !strings.HasPrefix(owner, "ip:") {
				changes = append(changes, Change{Kind: ChangeMoved, Time: s.Time, IP: s.IP, Other: owner})
			}
		}
		r.byIP[s.IP] = d.ID
	}
	if i := d.addr(s.IP); i >= 0 {
		d.Addrs[i].Last = s.Time
		return changes
	}
	hadV4 := slices.ContainsFunc(d.Addrs, func(a Addr) bool { return a.IP.Is4() })
	if !isNew && hadV4 && s.IP.Is4() && len(changes) == 0 {
		changes = append(changes, Change{Kind: ChangeAddr, Time: s.Time, IP: s.IP})
	}
	r.attach(d, Addr{IP: s.IP, First: s.Time, Last: s.Time})
	return changes
}

func (d *Device) merge(s *Sighting) {
	if s.Name != "" {
		i := slices.IndexFunc(d.Names, func(n Name) bool { return n.Source == s.Source })
		switch {
		case i >= 0:
			d.Names[i].Name, d.Names[i].Last = s.Name, s.Time
		case len(d.Names) < maxNames:
			d.Names = append(d.Names, Name{s.Name, s.Source, s.Time})
		}
	}
	h := &d.Hints
	h.VendorClass = cmp.Or(s.VendorClass, h.VendorClass)
	h.DHCPParams = cmp.Or(s.DHCPParams, h.DHCPParams)
	h.Model = cmp.Or(s.Model, h.Model)
	h.Server = cmp.Or(s.Server, h.Server)
	h.Router = h.Router || s.Router
	for _, v := range s.Services {
		if len(h.Services) < maxServices && !slices.Contains(h.Services, v) {
			h.Services = append(h.Services, v)
		}
	}
}

// evict drops the stalest device the user has not touched, so a flood of
// spoofed MACs cannot push out labelled devices.
func (r *Registry) evict() bool {
	var old *Device
	relays := map[string]bool{}
	for _, d := range r.byID {
		relays[d.Via] = true
	}
	for _, d := range r.byID {
		if !relays[d.ID] && d.Label == "" && d.Notes == "" && !d.Known && !d.KeepContent && !d.Self && !d.Online && (old == nil || d.LastSeen.Before(old.LastSeen)) {
			old = d
		}
	}
	if old == nil {
		return false
	}
	r.remove(old)
	return true
}

// Tick marks devices offline that have been silent too long.
func (r *Registry) Tick(now time.Time) []Change {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Change
	for id, d := range r.byID {
		if d.Online && now.Sub(d.LastSeen) >= r.offlineAfter {
			d.Online = false
			r.dirty[id] = true
			out = append(out, Change{Kind: ChangeOffline, Time: now, Device: d.clone()})
		}
	}
	return out
}

// Resolve returns the id of the device using a local address. For on-link
// addresses the frame's MAC identifies the device, or the relay it is behind,
// even if the address has since moved to another one; otherwise the address
// table decides.
func (r *Registry) Resolve(ip netip.Addr, mac decode.MAC, onLink bool) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if onLink && !mac.IsZero() && !mac.IsMulticast() {
		return r.sender(mac.String(), ip)
	}
	if id, ok := r.byIP[ip]; ok {
		return id
	}
	return "ip:" + ip.String()
}

// Get returns a copy of a device. It also accepts the id of an entry that has
// since been merged into another one.
func (r *Registry) Get(id string) (Device, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d := r.byID[r.current(id)]; d != nil {
		return d.clone(), true
	}
	return Device{}, false
}

// Current returns the id that now stands for id, which may have been merged.
func (r *Registry) Current(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.current(id)
}

func (r *Registry) current(id string) string {
	if r.byID[id] == nil && strings.Contains(id, "@") { // only these are ever merged
		for _, d := range r.byID {
			if slices.Contains(d.Former, id) {
				return d.ID
			}
		}
	}
	return id
}

// List returns copies of all devices ordered by first appearance.
func (r *Registry) List() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Device, 0, len(r.byID))
	for _, d := range r.byID {
		out = append(out, d.clone())
	}
	SortDevices(out)
	return out
}

// SortDevices orders devices by first appearance, then id.
func SortDevices(ds []Device) {
	slices.SortFunc(ds, func(a, b Device) int { return cmp.Or(a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.ID, b.ID)) })
}

// Meta holds user edits; nil fields are left unchanged.
type Meta struct {
	Label *string `json:"label"`
	Notes *string `json:"notes"`
	Known *bool   `json:"known"`

	KeepContent *bool `json:"keep_content"`
}

// Edit applies user edits and returns the updated device.
func (r *Registry) Edit(id string, m Meta) (Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id = r.current(id)
	d := r.byID[id]
	if d == nil {
		return Device{}, ErrNotFound
	}
	if m.Label != nil {
		d.Label = decode.CleanText([]byte(*m.Label), 64)
	}
	if m.Notes != nil {
		d.Notes = strings.TrimSpace((*m.Notes)[:min(len(*m.Notes), 4000)])
	}
	if m.Known != nil {
		d.Known = *m.Known
	}
	if m.KeepContent != nil {
		d.KeepContent = *m.KeepContent
		r.setKeeping()
	}
	r.dirty[id] = true
	return d.clone(), nil
}

// TakeDirty returns devices changed since the last call.
func (r *Registry) TakeDirty() []Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Device, 0, len(r.dirty))
	for id := range r.dirty {
		if d := r.byID[id]; d != nil {
			out = append(out, d.clone())
		}
	}
	clear(r.dirty)
	return out
}

// Counts returns the number of devices, how many are online, and how many were
// ignored because the inventory was full.
func (r *Registry) Counts() (total, online int, denied uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, d := range r.byID {
		if d.Online {
			online++
		}
	}
	return len(r.byID), online, r.denied
}
