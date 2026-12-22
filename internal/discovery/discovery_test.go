package discovery

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	t0 = time.Unix(1700000000, 0)
	a  = tp.H("00:26:ab:00:00:01", "192.168.1.10")
	b  = tp.H("da:a1:19:00:00:02", "192.168.1.11")
)

func kinds(cs []Change) (out []string) {
	for _, c := range cs {
		out = append(out, c.Kind)
	}
	return out
}

func TestVendor(t *testing.T) {
	for mac, want := range map[string]string{
		"00:00:0c:01:02:03": "Cisco Systems, Inc",
		"da:a1:19:00:00:00": "", // locally administered
		"00:00:00:00:00:00": "",
	} {
		m, _ := decode.ParseMAC(mac)
		if got := Vendor(m); got != want {
			t.Errorf("Vendor(%s) = %q, want %q", mac, got, want)
		}
	}
}

func TestRegistryLifecycle(t *testing.T) {
	r := NewRegistry(5*time.Minute, 100)
	step := func(name string, want []string, got []Change) {
		t.Helper()
		if !slices.Equal(kinds(got), want) {
			t.Errorf("%s: changes %v, want %v", name, kinds(got), want)
		}
	}
	arp := func(at time.Duration, h tp.Host) []Change {
		return r.Observe(Sighting{Time: t0.Add(at), Source: "arp", MAC: h.MAC, IP: h.IP})
	}
	step("first", []string{ChangeNew}, arp(0, a))
	step("repeat", nil, arp(time.Second, a))
	step("second device", []string{ChangeNew}, arp(time.Second, b))
	step("offline", []string{ChangeOffline, ChangeOffline}, r.Tick(t0.Add(6*time.Minute)))
	step("back online", []string{ChangeOnline}, arp(7*time.Minute, a))
	step("new address", []string{ChangeAddr}, arp(7*time.Minute, tp.Host{MAC: a.MAC, IP: netip.MustParseAddr("192.168.1.99")}))
	step("forwarded traffic cannot steal", nil, r.Observe(Sighting{Time: t0.Add(8 * time.Minute), Source: "traffic", MAC: a.MAC, IP: b.IP}))
	step("takeover", []string{ChangeMoved}, arp(8*time.Minute, tp.Host{MAC: a.MAC, IP: b.IP}))
	if d, _ := r.Get(b.MAC.String()); len(d.Addrs) != 0 || !d.RandomMAC {
		t.Errorf("previous owner: %+v", d)
	}
	if got := r.Resolve(b.IP, decode.MAC{}, false); got != a.MAC.String() {
		t.Errorf("Resolve = %s", got)
	}
	if got := r.Resolve(b.IP, b.MAC, true); got != b.MAC.String() {
		t.Errorf("on-link Resolve = %s, want the frame's sender", got)
	}
	if n := len(r.TakeDirty()); n != 2 {
		t.Errorf("%d dirty devices", n)
	}
	if len(r.TakeDirty()) != 0 {
		t.Error("dirty set not cleared")
	}

	label := "Anna's\x1b[31m phone"
	if d, err := r.Edit(b.MAC.String(), Meta{Label: &label}); err != nil || d.Label != "Anna's[31m phone" {
		t.Errorf("Edit: %+v %v", d.Label, err)
	}
	r2 := NewRegistry(time.Minute, 100)
	r2.Load(r.List())
	if d, ok := r2.Get(b.MAC.String()); !ok || d.Online || d.Label == "" {
		t.Errorf("reloaded: %+v", d)
	}
}

func TestRegistryBoundedUnderFlood(t *testing.T) {
	r := NewRegistry(time.Minute, 10)
	label := "keep"
	r.Observe(Sighting{Time: t0, Source: "arp", MAC: a.MAC, IP: a.IP})
	if _, err := r.Edit(a.MAC.String(), Meta{Label: &label}); err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		at := t0.Add(time.Duration(i) * 10 * time.Second)
		r.Tick(at)
		r.Observe(Sighting{Time: at, Source: "arp", MAC: decode.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}, IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})})
	}
	total, _, _ := r.Counts()
	if _, ok := r.Get(a.MAC.String()); !ok || total > 10 || len(r.byIP) > 10 {
		t.Errorf("total=%d ips=%d labelled kept=%v", total, len(r.byIP), ok)
	}
}

func TestAddressesBounded(t *testing.T) {
	r := NewRegistry(time.Minute, 10)
	for i := range 200 {
		r.Observe(Sighting{Time: t0.Add(time.Duration(i) * time.Second), Source: "ndp", MAC: a.MAC, IP: netip.MustParseAddr(fmt.Sprintf("fe80::%x", i+1))})
	}
	if d, _ := r.Get(a.MAC.String()); len(d.Addrs) != maxAddrs || len(r.byIP) != maxAddrs {
		t.Errorf("%d addresses, %d mappings", len(d.Addrs), len(r.byIP))
	}
}

func TestGuessType(t *testing.T) {
	tests := []struct {
		want string
		d    Device
	}{
		{"printer", Device{Hints: Hints{Services: []string{"_ipp._tcp"}}}},
		{"phone", Device{Hints: Hints{VendorClass: "android-dhcp-14"}}},
		{"computer", Device{Hints: Hints{VendorClass: "MSFT 5.0"}, Vendor: "TP-LINK TECHNOLOGIES CO.,LTD."}},
		{"router", Device{Hints: Hints{Router: true}, Vendor: "Synology Incorporated"}},
		{"media player", Device{Hints: Hints{Services: []string{"urn:schemas-upnp-org:device:zoneplayer:1"}}, Vendor: "Sonos, Inc."}},
		{"tablet", Device{Names: []Name{{Name: "Annas-iPad"}}}},
		{"", Device{}},
	}
	for _, tt := range tests {
		if got := guessType(&tt.d); got != tt.want {
			t.Errorf("got %q, want %q for %+v", got, tt.want, tt.d)
		}
	}
}

func extract(t *testing.T, nets *Nets, frame []byte) []Sighting {
	t.Helper()
	p := decode.Packet{Time: t0}
	if err := decode.Decode(frame, decode.LinkEthernet, &p); err != nil {
		t.Fatal(err)
	}
	var dns *decode.DNSMessage
	if p.SrcPort == 5353 || p.SrcPort == 5355 {
		dns, _ = decode.ParseDNS(p.Payload)
	}
	var out []Sighting
	Extract(&p, nets, dns, func(s Sighting) { out = append(out, s) })
	return out
}

func TestExtract(t *testing.T) {
	nets := NewNets(nil, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	mc := tp.H("01:00:5e:00:00:fb", "224.0.0.251")

	s := extract(t, nets, tp.ARP(1, tp.Host{MAC: a.MAC, IP: netip.IPv4Unspecified()}, a.IP))
	if len(s) != 1 || s[0].IP.IsValid() {
		t.Errorf("address probe must not claim an address: %+v", s)
	}
	s = extract(t, nets, tp.UDP(a, mc, 5353, 5353, tp.DNS("", 0, tp.A("other.local", "192.168.1.77", 1), tp.A("me.local", a.IP.String(), 1), tp.TXT("x", "md=HomePod"))))
	if len(s) != 1 || s[0].Name != "me" || s[0].Model != "HomePod" {
		t.Errorf("mDNS: %+v", s)
	}
	relay := tp.UDP(b, a, 67, 67, tp.DHCP(1, a.MAC, netip.Addr{}, map[uint8][]byte{53: {3}, 12: []byte("host-a")}))
	if s = extract(t, nets, relay); len(s) != 1 || s[0].MAC != a.MAC || s[0].Name != "host-a" {
		t.Errorf("relayed DHCP must describe the client: %+v", s)
	}
	search := []byte("M-SEARCH * HTTP/1.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
	if s = extract(t, nets, tp.UDP(a, mc, 50000, 1900, search)); len(s) != 1 || len(s[0].Services) != 0 {
		t.Errorf("a search is not an offer: %+v", s)
	}
}

func TestNets(t *testing.T) {
	n := NewNets(nil, nil)
	if !n.IsLocal(netip.MustParseAddr("10.1.2.3")) || n.IsLocal(netip.MustParseAddr("8.8.8.8")) {
		t.Error("private space should be the default")
	}
	p := netip.MustParsePrefix("2001:db8:1::/64")
	n.Learn(p)
	n.Learn(netip.MustParsePrefix("::/0"))
	if !n.IsOnLink(p.Addr().Next()) || n.IsLocal(netip.MustParseAddr("2600::1")) {
		t.Error("prefix learning")
	}
	fixed := NewNets([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")})
	fixed.Learn(p)
	if fixed.IsLocal(p.Addr()) || !fixed.IsLocal(netip.MustParseAddr("10.9.9.9")) || fixed.IsOnLink(netip.MustParseAddr("10.9.9.9")) {
		t.Error("configured networks")
	}
}

func TestLiveNetworkOddities(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tt := range []struct {
		name           string
		s              Sighting
		hostname, kind string
		services       int
	}{
		{"WebRTC name", Sighting{Source: "mdns", Name: "5d292964-e621-4b65-b2f7-9ac1422e2234"}, "", "", 0},
		{"PC with an AirPlay receiver", Sighting{Source: "mdns", Name: "desk", Model: "ShairportSync", Services: []string{"_services._dns-sd._udp", "_airplay._tcp", "_raop._tcp"}}, "desk", "computer", 2},
		{"extender", Sighting{Source: "mdns", IP: netip.MustParseAddr("192.168.1.60"), Name: "ext", Services: []string{"_mywifiext._tcp"}}, "ext", "Wi-Fi extender", 1},
	} {
		r := NewRegistry(5*time.Minute, 10)
		tt.s.Time, tt.s.MAC = now, decode.MAC{2, 0, 0, 0, 0, 1}
		r.Observe(tt.s)
		d := r.List()[0]
		if d.Hostname != tt.hostname || d.Type != tt.kind || len(d.Hints.Services) != tt.services {
			t.Errorf("%s: %q %q %v", tt.name, d.Hostname, d.Type, d.Hints.Services)
		}
		// Databases written by older versions hold the unfiltered data.
		old := Device{ID: "x", Names: []Name{{Name: tt.s.Name, Source: tt.s.Source}}, Hostname: tt.s.Name}
		r2 := NewRegistry(5*time.Minute, 10)
		r2.Load([]Device{old})
		if got, _ := r2.Get("x"); got.Hostname != tt.hostname {
			t.Errorf("%s: loaded as %q", tt.name, got.Hostname)
		}
	}
}
