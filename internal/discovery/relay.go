package discovery

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// A relay forwards for other devices under its own MAC address, so its MAC says
// nothing about who sent a frame. Wi-Fi extenders and virtual machines bridged
// onto Wi-Fi work like this. A relay is recognized by any of:
//
//   - a DHCP request in a frame that the client did not send itself. This also
//     gives the client's real MAC, which becomes its id;
//   - an extender announcing its setup service;
//   - two IPv4 addresses in use at the same time under different mDNS names.
//
// The last two show that the MAC is shared by an unknown number of devices.
// From then on every IPv4 address is a device of its own, "<MAC>@<address>",
// except those known to be the relay's. Nothing is guessed: what cannot be tied
// to a device behind the relay stays with the relay, without the names and
// services that came with it.

const extenderType = "Wi-Fi extender"

// Announced by extenders for their own setup page.
var extenderServices = []string{"_mywifiext."} // NETGEAR

const (
	claimDelay  = 2 * time.Second  // a DHCP server refuses a request sooner than this
	reuseAfter  = 30 * time.Minute // a lease is not given to someone else sooner than this
	maxClaims   = 1024
	maxEvidence = 1024
)

type relayed struct {
	mac string
	ip  netip.Addr
}

// claim is a DHCP request that has not been seen to succeed yet.
type claim struct {
	id    string // the client
	at    time.Time
	fresh bool // the address was in use shortly before, so its user is the client
}

// evidence is what one IPv4 address of a MAC said about itself since the start,
// kept in case the MAC turns out to be shared.
type evidence struct {
	first, last time.Time
	d           Device // only names and hints
}

// sender returns the id of the device using ip in frames of mac.
func (r *Registry) sender(mac string, ip netip.Addr) string {
	if id := r.behind[relayed{mac, ip}]; id != "" {
		return id
	}
	if x := r.byID[mac]; x != nil && !x.RelaySince.IsZero() && ip.Is4() && !ip.IsUnspecified() && x.addr(ip) < 0 {
		return mac + "@" + ip.String()
	}
	return mac
}

// identify returns the id of the device a sighting describes and whether the
// address is proven to belong to the MAC itself. It may first correct older
// attributions, and it removes from s what cannot be attributed.
func (r *Registry) identify(s *Sighting) (id string, own bool, changes []Change) {
	mac := s.MAC.String()
	switch {
	case s.MAC.IsZero():
		return cmp.Or(r.byIP[s.IP], "ip:"+s.IP.String()), false, nil
	case s.Source == "dhcp" || r.self[s.MAC]:
		return mac, false, nil
	}
	extender := slices.ContainsFunc(s.Services, func(v string) bool {
		return slices.ContainsFunc(extenderServices, func(w string) bool { return strings.Contains(v, w) })
	})
	x := r.byID[mac]
	if x == nil && extender {
		if x = r.add(mac, s.Time); x == nil {
			return mac, false, nil
		}
		changes = append(changes, Change{Kind: ChangeNew, Time: s.Time}) // Observe fills in the rest
	}
	if x == nil {
		r.record(mac, s)
		return mac, false, nil
	}

	v4 := s.IP.Is4()
	if v4 {
		k := relayed{mac, s.IP}
		if c, ok := r.claims[k]; ok && (!c.fresh || s.Time.Sub(c.at) >= claimDelay) {
			delete(r.claims, k)
			own = c.id == mac
			changes = append(changes, r.settle(x, s.IP, c.id, c.fresh, s.Time)...)
		}
		if extender && !own {
			own = true
			changes = append(changes, r.settle(x, s.IP, mac, true, s.Time)...)
		}
	}
	if x.RelaySince.IsZero() {
		if r.behind[relayed{mac, s.IP}] == "" {
			r.record(mac, s)
		}
		if extender || r.conflict(mac, s.IP) {
			ip := netip.Addr{}
			if own {
				ip = s.IP
			}
			changes = append(changes, r.split(x, ip, s.Time)...)
		}
	}
	if own {
		return mac, true, changes
	}
	if s.IP.IsValid() && !v4 {
		if to := r.attribute(x, s); to != "" {
			changes = append(changes, r.settle(x, s.IP, to, true, s.Time)...)
		}
	}
	if s.IP.IsValid() {
		id = r.sender(mac, s.IP)
	} else {
		id = mac
	}
	if holder := r.byIP[s.IP]; id != mac && r.byID[id] == nil && holder != "" && !s.authoritative() {
		id, s.IP = mac, netip.Addr{} // forwarded traffic must not steal an address
	}
	if id == mac && !x.RelaySince.IsZero() && (!s.IP.IsValid() || !v4) && !r.names(x, s) && !extender {
		s.Name, s.VendorClass, s.Model, s.Server, s.Services = "", "", "", "", nil
		s.Router = s.Router && x.Type != extenderType
	}
	return id, false, changes
}

// lease handles what a DHCP message says about the client d.
func (r *Registry) lease(d *Device, s *Sighting) []Change {
	if r.self[s.MAC] || r.self[s.Via] { // this host may forward for its own virtual machines
		return nil
	}
	if !s.Via.IsZero() {
		d.Via = s.Via.String()
	} else if s.Lease.IsValid() {
		d.Via = "" // the client sent the frame itself
	}
	if s.Lease.IsValid() {
		mac := cmp.Or(d.Via, d.ID)
		if len(r.claims) >= maxClaims {
			clear(r.claims) // better a separate entry than unbounded memory
		}
		h := r.byID[r.sender(mac, s.Lease)]
		r.claims[relayed{mac, s.Lease}] = claim{d.ID, s.Time, h.usedSince(s.Lease, s.Time.Add(-reuseAfter))}
	}
	x := r.byID[d.Via]
	if x == nil || !s.IP.IsValid() {
		return nil
	}
	k := relayed{d.Via, s.IP}
	h := r.byID[r.sender(d.Via, s.IP)]
	fresh := h.usedSince(s.IP, s.Time.Add(-reuseAfter))
	if c, ok := r.claims[k]; ok && c.id == d.ID {
		fresh = c.fresh
	}
	delete(r.claims, k)
	return r.settle(x, s.IP, d.ID, fresh, s.Time)
}

// usedSince reports whether d has used ip since t. d may be nil.
func (d *Device) usedSince(ip netip.Addr, t time.Time) bool {
	if d == nil {
		return false
	}
	i := d.addr(ip)
	return i >= 0 && !d.Addrs[i].Last.Before(t)
}

// settle records that an address seen on relay x belongs to the device id. same
// says that its previous user was that device all along.
func (r *Registry) settle(x *Device, ip netip.Addr, id string, same bool, t time.Time) []Change {
	from := r.sender(x.ID, ip)
	d, h := r.byID[id], r.byID[from]
	if d == nil || from == id {
		return nil
	}
	var changes []Change
	if h != nil && h.addr(ip) >= 0 {
		a := h.Addrs[h.addr(ip)]
		switch {
		case h == x && (!same || a.Own):
			r.detach(x, ip)
			r.strip(x)
		case h == x:
			if e := r.seen[x.ID][ip]; e != nil {
				d.absorb(&e.d)
			}
			r.detach(x, ip)
			r.strip(x)
			r.take(d, a)
			d.refresh()
			changes = append(changes, Change{Kind: ChangeSplit, Time: t, Device: d.clone(), IP: ip, Other: x.ID, Since: a.First})
		case same && strings.Contains(from, "@"):
			changes = append(changes, r.join(h, d, t))
		default:
			r.detach(h, ip) // the lease was given to another device
		}
	}
	if id != x.ID {
		r.behind[relayed{x.ID, ip}] = id
	}
	return changes
}

// take gives d an address along with its history.
func (r *Registry) take(d *Device, a Addr) {
	if o := r.byID[r.byIP[a.IP]]; o != nil && o != d {
		return // in use elsewhere by now
	}
	if a.First.Before(d.FirstSeen) {
		d.FirstSeen = a.First
	}
	if i := d.addr(a.IP); i >= 0 {
		b := &d.Addrs[i]
		b.Own = b.Own || a.Own
		if a.First.Before(b.First) {
			b.First = a.First
		}
		if a.Last.After(b.Last) {
			b.Last = a.Last
		}
		return
	}
	r.attach(d, a)
	r.dirty[d.ID] = true
}

// join merges the entry h into d, keeping what the user wrote.
func (r *Registry) join(h, d *Device, t time.Time) Change {
	addrs := slices.Clone(h.Addrs)
	r.remove(h)
	for _, a := range addrs {
		r.take(d, a)
	}
	if h.FirstSeen.Before(d.FirstSeen) {
		d.FirstSeen = h.FirstSeen
	}
	d.Label, d.Notes, d.Known = cmp.Or(d.Label, h.Label), cmp.Or(d.Notes, h.Notes), d.Known || h.Known
	if h.KeepContent {
		d.KeepContent = true
		r.setKeeping()
	}
	d.Former = slices.DeleteFunc(slices.Concat(d.Former, h.Former, []string{h.ID}), func(id string) bool { return id == d.ID })
	if n := len(d.Former); n > maxFormer {
		d.Former = d.Former[n-maxFormer:]
	}
	d.absorb(h)
	d.refresh()
	r.dirty[d.ID] = true
	return Change{Kind: ChangeMerged, Time: t, Device: d.clone(), Other: h.ID}
}

// absorb adds the announcements of o, which describe the same device.
func (d *Device) absorb(o *Device) {
	for _, n := range o.Names {
		if !slices.ContainsFunc(d.Names, func(m Name) bool { return m.Source == n.Source && !m.Last.Before(n.Last) }) {
			d.merge(&Sighting{Time: n.Last, Source: n.Source, Name: n.Name})
		}
	}
	h, p := &d.Hints, &o.Hints
	d.merge(&Sighting{Services: p.Services, VendorClass: cmp.Or(h.VendorClass, p.VendorClass), DHCPParams: cmp.Or(h.DHCPParams, p.DHCPParams),
		Model: cmp.Or(h.Model, p.Model), Server: cmp.Or(h.Server, p.Server), Router: p.Router})
}

// split turns x into a relay whose IPv4 addresses are devices of their own,
// except the relay's: own, if valid, and those already proven.
func (r *Registry) split(x *Device, own netip.Addr, t time.Time) []Change {
	x.RelaySince = t
	mine := func(a Addr) bool { return a.Own || a.IP == own }
	all := slices.DeleteFunc(slices.Clone(x.Addrs), func(a Addr) bool { return !a.IP.Is4() })
	known := slices.DeleteFunc(slices.Clone(all), func(a Addr) bool { return !mine(a) })
	if own.IsValid() && x.addr(own) < 0 {
		known = append(known, Addr{IP: own, First: t, Last: t})
	}
	var changes []Change
	for _, a := range all {
		if mine(a) {
			continue
		}
		r.detach(x, a.IP)
		// An address that was never in use alongside another may just be an
		// older one of the relay. Nobody can tell, so it is dropped.
		others := known
		if len(others) == 0 {
			others = all
		}
		if t.Sub(a.Last) >= r.offlineAfter && !slices.ContainsFunc(others, func(b Addr) bool { return a.IP != b.IP && !a.First.After(b.Last) && !b.First.After(a.Last) }) {
			continue
		}
		id := x.ID + "@" + a.IP.String()
		d := r.byID[id]
		if d == nil {
			if d = r.add(id, a.First); d == nil {
				continue
			}
		}
		d.Via, d.LastSeen, d.Online = x.ID, a.Last, t.Sub(a.Last) < r.offlineAfter
		if e := r.seen[x.ID][a.IP]; e != nil {
			d.absorb(&e.d)
		}
		r.take(d, a)
		d.refresh()
		changes = append(changes, Change{Kind: ChangeSplit, Time: t, Device: d.clone(), IP: a.IP, Other: x.ID, Since: a.First})
	}
	r.strip(x)
	r.forget(x.ID)
	return changes
}

// strip reduces the announcements credited to x to those made from addresses it
// still has. DHCP messages carry the client's MAC, so they are always its own.
func (r *Registry) strip(x *Device) {
	x.Names = slices.DeleteFunc(x.Names, func(n Name) bool { return n.Source != "dhcp" })
	// An extender passes on the router's advertisements.
	x.Hints = Hints{VendorClass: x.Hints.VendorClass, DHCPParams: x.Hints.DHCPParams, Router: x.Hints.Router && x.Type != extenderType}
	for ip, e := range r.seen[x.ID] {
		if x.addr(ip) >= 0 {
			x.absorb(&e.d)
		}
	}
	x.refresh()
	r.dirty[x.ID] = true
}

// attribute finds the device behind x, or x itself, that sent s from an IPv6
// address. It returns "" when there is no proof.
func (r *Registry) attribute(x *Device, s *Sighting) string {
	if r.behind[relayed{x.ID, s.IP}] != "" {
		return ""
	}
	for _, a := range s.Aliases {
		if a.Is4() {
			if id := r.sender(x.ID, a); id != x.ID && r.byID[id] != nil {
				return id
			}
		}
	}
	iid := s.IP.As16()
	stable := iid[11] == 0xff && iid[12] == 0xfe // built from a MAC, so the same under every prefix
	found := ""
	for id, d := range r.byID {
		if d.Via != x.ID {
			continue
		}
		match := s.Source == "mdns" && d.named(s.Name)
		if stable && !match {
			m := decode.MAC{iid[8] ^ 2, iid[9], iid[10], iid[13], iid[14], iid[15]}
			match = m.String() == d.MAC || slices.ContainsFunc(d.Addrs, func(a Addr) bool {
				b := a.IP.As16()
				return a.IP.Is6() && [8]byte(b[8:]) == [8]byte(iid[8:])
			})
		}
		if match {
			if found != "" {
				return "" // ambiguous
			}
			found = id
		}
	}
	if found != "" && r.names(x, s) {
		return ""
	}
	return found
}

// names reports whether s carries the name the relay x announces for itself.
func (r *Registry) names(x *Device, s *Sighting) bool {
	return s.Source == "mdns" && x.named(s.Name)
}

// named reports whether d announces name over mDNS.
func (d *Device) named(name string) bool {
	return name != "" && slices.ContainsFunc(d.Names, func(n Name) bool { return n.Source == "mdns" && strings.EqualFold(n.Name, name) })
}

// corroborate uses an mDNS announcement of a device behind a relay to find its IPv6 addresses and an older entry of the same device.
func (r *Registry) corroborate(d *Device, s *Sighting) []Change {
	x := r.byID[d.Via]
	if s.Source != "mdns" || x == nil {
		return nil
	}
	var changes []Change
	for _, ip := range s.Aliases {
		if ip.Is6() && r.byIP[ip] == x.ID {
			changes = append(changes, r.settle(x, ip, d.ID, true, s.Time)...)
		}
	}
	for _, a := range slices.Clone(d.Addrs) {
		// Same relay, address and name: the entry from before d's MAC was known.
		if h := r.byID[x.ID+"@"+a.IP.String()]; h != nil && h != d && d.MAC != "" && h.named(s.Name) {
			changes = append(changes, r.join(h, d, s.Time))
		}
	}
	return changes
}

// record keeps what an address says while its MAC is not known to be shared.
func (r *Registry) record(mac string, s *Sighting) {
	if !s.IP.Is4() {
		return
	}
	e := r.seen[mac][s.IP]
	if e == nil {
		if r.nSeen >= maxEvidence {
			r.expireEvidence()
		}
		if r.seen[mac] == nil {
			r.seen[mac] = map[netip.Addr]*evidence{}
		}
		e = &evidence{first: s.Time}
		r.seen[mac][s.IP] = e
		r.nSeen++
	}
	e.last = s.Time
	e.d.merge(s)
}

func (r *Registry) forget(mac string) {
	r.nSeen -= len(r.seen[mac])
	delete(r.seen, mac)
}

// expireEvidence drops the older half.
func (r *Registry) expireEvidence() {
	var ts []time.Time
	for _, m := range r.seen {
		for _, e := range m {
			ts = append(ts, e.last)
		}
	}
	slices.SortFunc(ts, time.Time.Compare)
	limit := ts[len(ts)/2]
	r.nSeen = 0
	for mac, m := range r.seen {
		maps.DeleteFunc(m, func(_ netip.Addr, e *evidence) bool { return !e.last.After(limit) })
		if r.nSeen += len(m); len(m) == 0 {
			delete(r.seen, mac)
		}
	}
}

// conflict reports whether another address of mac was in use at the same time
// as ip under a different name. One host has one name on all its addresses.
func (r *Registry) conflict(mac string, ip netip.Addr) bool {
	e := r.seen[mac][ip]
	if e == nil {
		return false
	}
	for other, f := range r.seen[mac] {
		// Both must have been heard after the other one appeared, which a
		// device that changes its name and address does not do.
		if other != ip && f.last.After(e.first) && e.last.After(f.first) && differ(e.d.mdnsName(), f.d.mdnsName()) {
			return true
		}
	}
	return false
}

func (d *Device) mdnsName() string {
	for _, n := range d.Names {
		if n.Source == "mdns" && !throwawayName.MatchString(n.Name) {
			return strings.ToLower(n.Name)
		}
	}
	return ""
}

// differ reports whether two mDNS names belong to different hosts. A host that
// finds its name taken, even by itself on another interface, appends a number.
func differ(a, b string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	base := func(s string) string {
		if i := strings.LastIndexByte(s, '-'); i > 0 && strings.Trim(s[i+1:], "0123456789") == "" {
			return s[:i]
		}
		return s
	}
	return base(a) != b && a != base(b)
}
