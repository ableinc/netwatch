package discovery

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	ext    = tp.Extender
	extID  = ext.MAC.String()
	tv     = tp.TV
	tvID   = extID + "@" + tv.IP.String()
	tablet = tp.TabletMAC
	tabID  = tablet.String()
)

// net feeds sightings to a registry with a settable clock.
type lan struct {
	*testing.T
	r  *Registry
	at time.Time
}

func newLAN(t *testing.T) *lan {
	return &lan{t, NewRegistry(5*time.Minute, 50, tp.Laptop.MAC), t0}
}

func (l *lan) see(after time.Duration, s Sighting) []Change {
	l.at = l.at.Add(after)
	s.Time = l.at
	return l.r.Observe(s)
}

func (l *lan) arp(h tp.Host) []Change {
	return l.see(time.Second, Sighting{Source: "arp", MAC: h.MAC, IP: h.IP})
}

func (l *lan) mdns(h tp.Host, name string, services ...string) []Change {
	return l.see(time.Second, Sighting{Source: "mdns", MAC: h.MAC, IP: h.IP, Name: name, Services: services})
}

func (l *lan) request(client decode.MAC, via decode.MAC, ip netip.Addr) []Change {
	return l.see(time.Second, Sighting{Source: "dhcp", MAC: client, Via: via, Lease: ip, Name: "client"})
}

func (l *lan) want(id string, ips ...string) Device {
	l.Helper()
	d, ok := l.r.byID[id]
	if !ok {
		l.Fatalf("no device %s", id)
	}
	var got []string
	for _, a := range d.Addrs {
		got = append(got, a.IP.String())
	}
	slices.Sort(got)
	slices.Sort(ips)
	if !slices.Equal(got, ips) {
		l.Errorf("%s has %v, want %v", id, got, ips)
	}
	l.check()
	return d.clone()
}

// check verifies that the indexes agree with the devices.
func (l *lan) check() {
	l.Helper()
	r, held, records := l.r, 0, 0
	for id, d := range r.byID {
		if d.ID != id {
			l.Fatalf("%s filed under %s", d.ID, id)
		}
		for _, a := range d.Addrs {
			held++
			if r.byIP[a.IP] != id {
				l.Fatalf("%s holds %s, but the index says %q", id, a.IP, r.byIP[a.IP])
			}
		}
		if len(d.Addrs) > maxAddrs || len(d.Names) > maxNames || len(d.Former) > maxFormer || len(d.Hints.Services) > maxServices {
			l.Fatalf("%s exceeds its limits: %+v", id, d)
		}
	}
	if held != len(r.byIP) {
		l.Fatalf("%d addresses held, %d indexed", held, len(r.byIP))
	}
	for k, id := range r.behind {
		if r.byID[id] == nil {
			l.Fatalf("%v maps to %s, which is gone", k, id)
		}
	}
	for _, m := range r.seen {
		records += len(m)
	}
	if records != r.nSeen || records > maxEvidence || len(r.claims) > maxClaims || len(r.byID) > r.max {
		l.Fatalf("records=%d counted=%d claims=%d devices=%d", records, r.nSeen, len(r.claims), len(r.byID))
	}
}

func TestExtenderAnnouncesItself(t *testing.T) {
	l := newLAN(t)
	l.arp(tv)
	l.mdns(tv, "living-room", "_airplay._tcp")
	l.want(extID, "192.168.1.61") // all that can be known so far
	got := l.mdns(ext, "ext", "_mywifiext._tcp")
	if !slices.Contains(kinds(got), ChangeSplit) || got[0].Other != extID || got[0].Device.ID != tvID || !got[0].Since.Equal(t0.Add(time.Second)) {
		t.Errorf("changes %+v", got)
	}
	x, d := l.want(extID, "192.168.1.60"), l.want(tvID, "192.168.1.61")
	if x.Type != extenderType || x.Hostname != "ext" || len(x.Hints.Services) != 1 || x.RelaySince.IsZero() {
		t.Errorf("extender: %+v", x)
	}
	if d.Hostname != "living-room" || d.Type != "media player" || d.Via != extID || d.MAC != "" || d.Vendor != "" || !d.Online || !d.FirstSeen.Equal(t0.Add(time.Second)) {
		t.Errorf("TV: %+v", d)
	}
	for ip, want := range map[netip.Addr]string{ext.IP: extID, tv.IP: tvID, tp.Tablet.IP: extID + "@192.168.1.62", netip.IPv4Unspecified(): extID, netip.MustParseAddr("fe80::1"): extID} {
		if got := l.r.Resolve(ip, ext.MAC, true); got != want {
			t.Errorf("Resolve(%s) = %s, want %s", ip, got, want)
		}
	}
	// Later arrivals are new devices, and keep the extender online.
	l.r.Tick(l.at.Add(time.Hour))
	l.at = l.at.Add(time.Hour)
	got = l.arp(tp.Tablet)
	if !slices.Equal(kinds(got), []string{ChangeNew, ChangeOnline}) || got[0].Relay != "ext" || got[1].Device.ID != extID {
		t.Errorf("tablet: %+v", got)
	}
	// Announcements that cannot be tied to one of them are not credited.
	l.see(1, Sighting{Source: "ssdp", MAC: ext.MAC, IP: netip.MustParseAddr("fe80::99"), Server: "Roku/9", Router: true})
	if x = l.want(extID, "192.168.1.60", "fe80::99"); x.Hints.Server != "" || x.Hints.Router || x.Type != extenderType {
		t.Errorf("extender polluted: %+v", x.Hints)
	}
}

func TestSharedMACFoundByNames(t *testing.T) {
	l := newLAN(t)
	l.mdns(ext, "kitchen", "_hap._tcp")
	l.mdns(tv, "living-room", "_airplay._tcp")
	l.want(extID, "192.168.1.60", "192.168.1.61")
	l.see(time.Second, Sighting{Source: "traffic", MAC: ext.MAC, IP: ext.IP})
	x := l.want(extID) // neither address is known to be its own
	if x.Type != "network bridge" || x.Hostname != "" {
		t.Errorf("relay: %+v", x)
	}
	if d := l.want(extID+"@192.168.1.60", "192.168.1.60"); d.Hostname != "kitchen" || d.Type != "smart home" {
		t.Errorf("first: %+v", d)
	}
	l.want(tvID, "192.168.1.61")
	// Proof arrives later: the relay renews its own lease.
	l.request(ext.MAC, decode.MAC{}, ext.IP)
	l.arp(ext)
	got := l.arp(ext)
	l.arp(ext)
	x = l.want(extID, "192.168.1.60")
	if x.Hostname != "client" || !slices.Contains(x.Former, extID+"@192.168.1.60") || !x.Addrs[0].Own {
		t.Errorf("after proof: %+v (%v)", x, kinds(got))
	}
}

func TestNotShared(t *testing.T) {
	second, v6 := tp.Host{MAC: ext.MAC, IP: tv.IP}, tp.Host{MAC: ext.MAC, IP: netip.MustParseAddr("fe80::5")}
	for name, steps := range map[string]func(l *lan){
		"several addresses, one name": func(l *lan) {
			for range 3 {
				l.mdns(ext, "server")
				l.mdns(second, "Server")
			}
		},
		"name taken by itself on another interface": func(l *lan) {
			for range 3 {
				l.mdns(ext, "server")
				l.mdns(second, "server-2")
			}
		},
		"browser names": func(l *lan) {
			for range 3 {
				l.mdns(ext, "server")
				l.mdns(second, "5d292964-e621-4b65-b2f7-9ac1422e2234")
			}
		},
		"renamed with a new address": func(l *lan) {
			l.mdns(ext, "old")
			l.mdns(ext, "old")
			l.mdns(second, "new")
			l.mdns(second, "new")
		},
		"IPv6": func(l *lan) {
			for range 3 {
				l.mdns(ext, "one")
				l.mdns(v6, "two")
			}
		},
	} {
		l := newLAN(t)
		steps(l)
		if d := l.r.byID[extID]; len(l.r.byID) != 1 || !d.RelaySince.IsZero() {
			t.Errorf("%s: split into %d devices", name, len(l.r.byID))
		}
		l.check()
	}
	l := newLAN(t)
	for range 3 { // this host may well have containers with their own addresses
		l.mdns(tp.Laptop, "one")
		l.mdns(tp.Host{MAC: tp.Laptop.MAC, IP: tv.IP}, "two")
	}
	if len(l.r.byID) != 1 {
		t.Error("this host was split")
	}
}

func TestDHCPRevealsClientBehindRelay(t *testing.T) {
	l := newLAN(t)
	l.mdns(ext, "ext", "_mywifiext._tcp")
	l.arp(tv)
	label := "TV in the den"
	if _, err := l.r.Edit(tvID, Meta{Label: &label, KeepContent: new(true)}); err != nil {
		t.Fatal(err)
	}
	// The TV restarts. Its request shows its MAC, but is not trusted until the
	// server had time to refuse it.
	l.request(tablet, ext.MAC, tv.IP)
	l.arp(tv)
	l.want(tvID, "192.168.1.61")
	got := l.see(2*time.Second, Sighting{Source: "arp", MAC: ext.MAC, IP: tv.IP})
	if !slices.Equal(kinds(got), []string{ChangeMerged}) || got[0].Other != tvID || got[0].Device.ID != tabID {
		t.Errorf("changes %+v", got)
	}
	d := l.want(tabID, "192.168.1.61")
	if k := l.r.Keeping(); !d.KeepContent || k == nil || !slices.Equal(*k, []string{tabID}) {
		t.Errorf("keeping plaintext of %v", k)
	}
	if d.Label != label || d.Via != extID || d.MAC != tabID || !d.FirstSeen.Equal(t0.Add(2*time.Second)) {
		t.Errorf("merged: %+v", d)
	}
	if old, ok := l.r.Get(tvID); !ok || old.ID != tabID {
		t.Error("the old id no longer finds the device")
	}
	// It now keeps its identity when its address changes.
	l.request(tablet, ext.MAC, tp.Tablet.IP)
	if got := l.arp(tp.Tablet); !slices.Equal(kinds(got), []string{ChangeAddr}) || got[0].Device.ID != tabID {
		t.Errorf("new lease: %+v", got)
	}
	// Restarting netwatch forgets nothing.
	r2 := NewRegistry(5*time.Minute, 50)
	r2.Load(l.r.List())
	l.r = r2
	if got := r2.Resolve(tp.Tablet.IP, ext.MAC, true); got != tabID {
		t.Errorf("after a restart: %s", got)
	}
	if got := r2.Resolve(netip.MustParseAddr("192.168.1.77"), ext.MAC, true); got != extID+"@192.168.1.77" {
		t.Errorf("after a restart, unknown address: %s", got)
	}
	l.check()
}

func TestRefusedAndReassignedLeases(t *testing.T) {
	l := newLAN(t)
	l.mdns(ext, "ext", "_mywifiext._tcp")
	l.mdns(tv, "living-room")
	l.request(tablet, ext.MAC, tv.IP) // a returning device asks for its old address
	l.see(time.Millisecond, Sighting{Source: "dhcp", MAC: tablet, Refused: true})
	l.see(time.Minute, Sighting{Source: "arp", MAC: ext.MAC, IP: tv.IP})
	l.want(tvID, "192.168.1.61")
	l.want(tabID)

	// Hours later the address has a new user. The TV's entry must not become it.
	l.see(5*time.Hour, Sighting{Source: "dhcp", MAC: tablet, Via: ext.MAC, Lease: tv.IP})
	if got := l.arp(tv); len(got) != 0 {
		t.Errorf("reassigned lease: %+v", got)
	}
	l.want(tvID)
	l.want(tabID, "192.168.1.61")
	// Unless it goes by the same name.
	if got := l.mdns(tv, "living-room"); !slices.Equal(kinds(got), []string{ChangeMerged}) {
		t.Errorf("same name: %+v", got)
	}
	if _, ok := l.r.byID[tvID]; ok {
		t.Error("two entries for one device")
	}
	l.check()
}

func TestMACTranslationWithoutExtenderEvidence(t *testing.T) {
	// A laptop that bridges a virtual machine onto Wi-Fi: only the VM's address
	// is proven to be someone else's.
	l := newLAN(t)
	l.mdns(ext, "laptop")
	l.request(tablet, ext.MAC, tv.IP)
	l.arp(tv)
	if x := l.want(extID, "192.168.1.60"); !x.RelaySince.IsZero() || x.Hostname != "laptop" {
		t.Errorf("laptop: %+v", x)
	}
	if d := l.want(tabID, "192.168.1.61"); d.Via != extID {
		t.Errorf("VM: %+v", d)
	}
	// It moves to a cable, and back.
	direct := tp.Host{MAC: tablet, IP: tv.IP}
	for range 2 {
		if got := l.arp(direct); len(got) != 0 || l.want(tabID, "192.168.1.61").Via != "" {
			t.Errorf("direct: %+v", got)
		}
		if got := l.arp(tv); len(got) != 0 || l.want(tabID, "192.168.1.61").Via != extID {
			t.Errorf("behind the relay: %+v", got)
		}
	}
}

func TestIPv6BehindRelay(t *testing.T) {
	l := newLAN(t)
	l.mdns(ext, "ext", "_mywifiext._tcp")
	l.mdns(tv, "living-room")
	at := func(ip string) tp.Host { return tp.Host{MAC: ext.MAC, IP: netip.MustParseAddr(ip)} }
	named, listed, eui, other := at("2001:db8::1"), at("2001:db8::2"), at("fe80::f218:98ff:feaa:62"), at("2001:db8::4")
	for _, h := range []tp.Host{named, listed, eui, other} {
		l.arp(h)
	}
	l.want(extID, "192.168.1.60", "2001:db8::1", "2001:db8::2", "2001:db8::4", "fe80::f218:98ff:feaa:62")
	l.mdns(named, "Living-Room")
	l.see(time.Second, Sighting{Source: "mdns", MAC: ext.MAC, IP: tv.IP, Name: "living-room", Aliases: []netip.Addr{listed.IP}})
	l.request(tablet, ext.MAC, tp.Tablet.IP)
	l.arp(tp.Tablet)
	l.arp(eui)
	l.arp(at("2001:db8::f218:98ff:feaa:62"))
	l.mdns(at("2001:db8::4"), "ext")
	l.want(tvID, "192.168.1.61", "2001:db8::1", "2001:db8::2")
	l.want(tabID, "192.168.1.62", "fe80::f218:98ff:feaa:62", "2001:db8::f218:98ff:feaa:62")
	l.want(extID, "192.168.1.60", "2001:db8::4")
	if got := l.r.Resolve(named.IP, ext.MAC, true); got != tvID {
		t.Errorf("Resolve = %s", got)
	}
}

// Databases of older versions hold one entry for everything behind the MAC.
func TestSplitStoredEntry(t *testing.T) {
	day := func(n int) time.Time { return t0.AddDate(0, 0, n) }
	addr := func(ip string, from, to int) Addr {
		return Addr{IP: netip.MustParseAddr(ip), First: day(from), Last: day(to)}
	}
	l := newLAN(t)
	l.r.Load([]Device{{ID: extID, MAC: extID, Label: "mine", FirstSeen: day(-9), LastSeen: day(-1),
		Names: []Name{{"living-room", "mdns", day(-1)}}, Hints: Hints{Services: []string{"_mywifiext._tcp", "_airplay._tcp"}, Server: "WebOS"},
		Addrs: []Addr{addr("192.168.1.150", -9, -8), addr("192.168.1.60", -7, -1), addr("192.168.1.61", -5, -2)}}})
	got := l.mdns(ext, "ext", "_mywifiext._tcp")
	if !slices.Equal(kinds(got), []string{ChangeSplit, ChangeOnline}) {
		t.Errorf("changes %v", kinds(got))
	}
	if x := l.want(extID, "192.168.1.60"); x.Label != "mine" || x.Hostname != "ext" || x.Hints.Server != "" || len(x.Hints.Services) != 1 {
		t.Errorf("extender: %+v", x)
	}
	if d := l.want(tvID, "192.168.1.61"); d.Online || !d.FirstSeen.Equal(day(-5)) || !d.LastSeen.Equal(day(-2)) {
		t.Errorf("TV: %+v", d)
	}
	if len(l.r.byID) != 2 {
		t.Error("an old address of the extender became a device")
	}
}

func TestRelayCannotSilentlyTakeAddresses(t *testing.T) {
	l := newLAN(t)
	l.arp(tp.Router)
	l.mdns(ext, "ext", "_mywifiext._tcp")
	spoof := tp.Host{MAC: ext.MAC, IP: tp.Router.IP}
	if l.see(time.Second, Sighting{Source: "traffic", MAC: spoof.MAC, IP: spoof.IP}); len(l.r.byID) != 2 {
		t.Error("traffic created a device for an address in use")
	}
	l.want(tp.Router.MAC.String(), "192.168.1.1")
	if got := l.arp(spoof); !slices.Contains(kinds(got), ChangeMoved) {
		t.Errorf("claiming the router's address raised %v", kinds(got))
	}
}

func TestRelayWithDevicesIsNotEvicted(t *testing.T) {
	l := newLAN(t)
	l.r.max = 3
	l.mdns(ext, "ext", "_mywifiext._tcp")
	l.arp(tv)
	l.at = l.at.Add(time.Hour)
	for i := range 20 {
		l.r.Tick(l.at.Add(6 * time.Minute))
		l.see(6*time.Minute, Sighting{Source: "arp", MAC: decode.MAC{2, 9, 0, 0, 0, byte(i)}, IP: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})})
		l.check()
		if _, ok := l.r.byID[tvID]; ok && l.r.byID[extID] == nil {
			t.Fatal("relay evicted before the devices behind it")
		}
	}
}

// Any order of any evidence must leave the indexes consistent and bounded.
func TestRegistryInvariants(t *testing.T) {
	for seed := range uint64(300) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		l := newLAN(t)
		l.r.max = 12
		mac := func() decode.MAC { return decode.MAC{2, 0, 0, 0, 0, byte(rnd.IntN(5))} }
		ip := func() netip.Addr {
			switch rnd.IntN(6) {
			case 0:
				return netip.Addr{}
			case 1:
				return netip.MustParseAddr(fmt.Sprintf("fe80::ff:fe00:%x", rnd.IntN(4)))
			}
			return netip.AddrFrom4([4]byte{10, 0, 0, byte(1 + rnd.IntN(6))})
		}
		for range 400 {
			s := Sighting{Source: []string{"arp", "traffic", "mdns", "dhcp", "probe"}[rnd.IntN(5)], MAC: mac(), IP: ip()}
			switch s.Source {
			case "mdns":
				s.Name, s.Aliases = fmt.Sprintf("host%d", rnd.IntN(4)), []netip.Addr{ip()}
				if rnd.IntN(20) == 0 {
					s.Services = []string{"_mywifiext._tcp"}
				}
			case "dhcp":
				s.Lease, s.Refused = ip(), rnd.IntN(5) == 0
				if rnd.IntN(2) == 0 {
					if s.Via = mac(); s.Via == s.MAC {
						s.Via = decode.MAC{}
					}
				}
			case "probe":
				s.MAC = decode.MAC{}
			}
			after := time.Duration(rnd.IntN(4000)) * time.Millisecond
			if rnd.IntN(50) == 0 {
				after = time.Hour
			}
			l.see(after, s)
			l.r.Tick(l.at)
			l.check()
			if rnd.IntN(100) == 0 {
				r := NewRegistry(5*time.Minute, 12)
				r.Load(l.r.List())
				l.r = r
				l.check()
			}
		}
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

func TestEvidenceBounded(t *testing.T) {
	l := newLAN(t)
	l.r.max = 5000
	for i := range 3000 {
		l.mdns(tp.Host{MAC: decode.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}, IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})}, "x")
		l.request(decode.MAC{2, 1, 0, 0, byte(i >> 8), byte(i)}, decode.MAC{}, netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}))
	}
	l.check()
}
