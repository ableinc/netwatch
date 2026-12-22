package discovery

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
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
)

// Change reports something noteworthy about the inventory.
type Change struct {
	Kind   string
	Time   time.Time
	Device Device
	IP     netip.Addr
	Other  string // previous owner, for ChangeMoved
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
}

// NewRegistry returns an empty registry. self lists the MACs of this host.
func NewRegistry(offlineAfter time.Duration, maxDevices int, self ...decode.MAC) *Registry {
	r := &Registry{offlineAfter: offlineAfter, max: maxDevices, self: map[decode.MAC]bool{},
		byID: map[string]*Device{}, byIP: map[netip.Addr]string{}, dirty: map[string]bool{}}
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
		}
	}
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
	id := s.MAC.String()
	if s.MAC.IsZero() {
		if id = r.byIP[s.IP]; id == "" {
			id = "ip:" + s.IP.String()
		}
	}
	var changes []Change
	d := r.byID[id]
	isNew := d == nil
	if isNew {
		if len(r.byID) >= r.max && !r.evict() {
			r.denied++
			return nil
		}
		d = &Device{ID: id, FirstSeen: s.Time, LastSeen: s.Time, Online: true}
		if !s.MAC.IsZero() {
			d.MAC, d.Vendor, d.RandomMAC, d.Self = id, Vendor(s.MAC), s.MAC.IsLocal(), r.self[s.MAC]
		}
		r.byID[id] = d
	}
	if s.Time.After(d.LastSeen) {
		d.LastSeen = s.Time
	}
	if !d.Online {
		d.Online = true
		changes = append(changes, Change{Kind: ChangeOnline, Time: s.Time})
	}
	if s.IP.IsValid() {
		changes = append(changes, r.bind(d, &s, isNew)...)
	}
	d.merge(&s)
	d.refresh()
	r.dirty[id] = true
	if isNew {
		changes = append([]Change{{Kind: ChangeNew, Time: s.Time}}, changes...)
	}
	for i := range changes {
		changes[i].Device = d.clone()
	}
	return changes
}

func (r *Registry) bind(d *Device, s *Sighting, isNew bool) []Change {
	var changes []Change
	if owner := r.byIP[s.IP]; owner != d.ID {
		if owner != "" && !s.authoritative() {
			return nil // forwarded traffic must not steal an address
		}
		if o := r.byID[owner]; o != nil {
			o.Addrs = slices.DeleteFunc(o.Addrs, func(a Addr) bool { return a.IP == s.IP })
			r.dirty[owner] = true
			if !strings.HasPrefix(owner, "ip:") {
				changes = append(changes, Change{Kind: ChangeMoved, Time: s.Time, IP: s.IP, Other: owner})
			}
		}
		r.byIP[s.IP] = d.ID
	}
	if i := slices.IndexFunc(d.Addrs, func(a Addr) bool { return a.IP == s.IP }); i >= 0 {
		d.Addrs[i].Last = s.Time
		return changes
	}
	hadV4 := slices.ContainsFunc(d.Addrs, func(a Addr) bool { return a.IP.Is4() })
	if !isNew && hadV4 && s.IP.Is4() && len(changes) == 0 {
		changes = append(changes, Change{Kind: ChangeAddr, Time: s.Time, IP: s.IP})
	}
	if len(d.Addrs) >= maxAddrs { // IPv6 privacy addresses pile up; drop the stalest
		i := 0
		for j, a := range d.Addrs {
			if a.Last.Before(d.Addrs[i].Last) {
				i = j
			}
		}
		if r.byIP[d.Addrs[i].IP] == d.ID {
			delete(r.byIP, d.Addrs[i].IP)
		}
		d.Addrs = slices.Delete(d.Addrs, i, i+1)
	}
	d.Addrs = append(d.Addrs, Addr{IP: s.IP, First: s.Time, Last: s.Time})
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
	for _, d := range r.byID {
		if d.Label == "" && d.Notes == "" && !d.Known && !d.Self && !d.Online && (old == nil || d.LastSeen.Before(old.LastSeen)) {
			old = d
		}
	}
	if old == nil {
		return false
	}
	for _, a := range old.Addrs {
		if r.byIP[a.IP] == old.ID {
			delete(r.byIP, a.IP)
		}
	}
	delete(r.byID, old.ID)
	delete(r.dirty, old.ID)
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
// addresses the frame's MAC identifies the device even if the address has since
// moved to another one; otherwise the address table decides.
func (r *Registry) Resolve(ip netip.Addr, mac decode.MAC, onLink bool) string {
	if onLink && !mac.IsZero() && !mac.IsMulticast() {
		return mac.String()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id, ok := r.byIP[ip]; ok {
		return id
	}
	return "ip:" + ip.String()
}

// Get returns a copy of a device.
func (r *Registry) Get(id string) (Device, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.byID[id]
	if !ok {
		return Device{}, false
	}
	return d.clone(), true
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
}

// Edit applies user edits and returns the updated device.
func (r *Registry) Edit(id string, m Meta) (Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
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
