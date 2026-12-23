package testpkt

import (
	"net/netip"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// ScenarioStart is the timestamp of the first scenario packet.
var ScenarioStart = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)

// Hosts of the home network scenario.
var (
	Router  = H("00:11:32:aa:00:01", "192.168.1.1")
	Laptop  = H("a4:83:e7:aa:00:10", "192.168.1.10")
	Laptop6 = H("a4:83:e7:aa:00:10", "2001:db8:1::10")
	Printer = H("00:26:ab:aa:00:20", "192.168.1.20")
	Camera  = H("24:0a:c4:aa:00:30", "192.168.1.30")
	NAS     = H("00:11:32:aa:00:40", "192.168.1.40")
	Phone   = H("da:a1:19:aa:00:50", "192.168.1.50") // randomized MAC

	// A Wi-Fi extender that sends its clients' traffic under its own MAC.
	Extender = H("02:1b:2f:aa:00:60", "192.168.1.60")
	TV       = Host{Extender.MAC, netip.MustParseAddr("192.168.1.61")}
	Tablet   = Host{Extender.MAC, netip.MustParseAddr("192.168.1.62")}

	TabletMAC = decode.MAC{0xf0, 0x18, 0x98, 0xaa, 0, 0x62} // only its DHCP messages show it
)

// via returns a remote address as seen on the LAN: behind the router's MAC.
func via(ip string) Host { return Host{Router.MAC, netip.MustParseAddr(ip)} }

func mcast(ip string) Host {
	a := netip.MustParseAddr(ip)
	b := a.As16()
	if a.Is4() {
		return Host{decode.MAC{1, 0, 0x5e, b[13] & 0x7f, b[14], b[15]}, a}
	}
	return Host{decode.MAC{0x33, 0x33, b[12], b[13], b[14], b[15]}, a}
}

// Scenario passes write the frames of a small home network: address assignment,
// service announcements, TLS, QUIC and plaintext traffic, a camera using an
// unexpected resolver, a phone that joins later and takes over an address, and a
// TV and a tablet behind a Wi-Fi extender.
func Scenario(write func(ts time.Time, wireLen int, data []byte) error) error {
	var err error
	at := ScenarioStart
	put := func(frames ...[]byte) {
		for _, f := range frames {
			if err == nil {
				err = write(at, len(f), f)
			}
			at = at.Add(3 * time.Millisecond)
		}
	}
	zero, bcast := Host{IP: netip.IPv4Unspecified()}, Host{decode.MAC{255, 255, 255, 255, 255, 255}, netip.MustParseAddr("255.255.255.255")}
	zero.MAC = Laptop.MAC

	put(ARP(1, Router, Laptop.IP))
	put(UDP(zero, bcast, 68, 67, DHCP(1, Laptop.MAC, netip.Addr{}, map[uint8][]byte{53: {decode.DHCPRequest}, 12: []byte("anna-macbook"), 55: {1, 121, 3, 6}, 50: Laptop.IP.AsSlice()})))
	put(UDP(Router, Laptop, 67, 68, DHCP(2, Laptop.MAC, Laptop.IP, map[uint8][]byte{53: {decode.DHCPAck}, 6: Router.IP.AsSlice()})))
	put(ARP(1, Laptop, Router.IP), ARP(2, Printer, Router.IP), ARP(2, Camera, Router.IP), ARP(2, NAS, Router.IP))

	// Router advertisement with the on-link prefix 2001:db8:1::/64.
	ra := append([]byte{134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1}, Router.MAC[:]...)
	ra = append(ra, 3, 4, 64, 0xc0, 0, 0, 14, 16, 0, 0, 7, 8, 0, 0, 0, 0)
	ra = append(ra, netip.MustParseAddr("2001:db8:1::").AsSlice()...)
	put(IP(Host{Router.MAC, netip.MustParseAddr("fe80::1")}, mcast("ff02::1"), decode.ProtoICMPv6, ra, 2))

	put(UDP(Printer, mcast("224.0.0.251"), 5353, 5353, DNS("", 0,
		PTR("_ipp._tcp.local", "Office Printer._ipp._tcp.local"), SRV("Office Printer._ipp._tcp.local", "office-printer.local", 631),
		TXT("Office Printer._ipp._tcp.local", "ty=EPSON WF-2830"), A("office-printer.local", Printer.IP.String(), 120))))

	// Laptop: DNS through the router, then TLS with a real ClientHello.
	put(UDP(Laptop, Router, 51000, 53, DNS("www.example.com", decode.TypeA)))
	put(UDP(Router, Laptop, 53, 51000, DNS("www.example.com", decode.TypeA, CNAME("www.example.com", "edge.example.net", 300), A("edge.example.net", "93.184.216.34", 300))))
	put(Conn(Laptop, via("93.184.216.34"), 50001, 443, TLSClientHello("www.example.com", "h2", "http/1.1"), make([]byte, 20000), make([]byte, 700))...)
	// The same server without SNI: the name must come from DNS.
	put(Conn(Laptop, via("93.184.216.34"), 50002, 9000, []byte{0, 1, 2, 3}, []byte{4, 5})...)
	// QUIC over IPv6, ClientHello split over two packets, second half first.
	hello, dcid, web6 := QUICClientHello("video.example.org"), []byte("scenario"), via("2001:db8:ffff::1")
	mid := len(hello) / 2
	put(UDP(Laptop6, web6, 50003, 443, QUICInitial(dcid, 0, CryptoFrame(mid, hello[mid:]))),
		UDP(Laptop6, web6, 50003, 443, QUICInitial(dcid, 1, CryptoFrame(0, hello[:mid]))),
		UDP(web6, Laptop6, 443, 50003, make([]byte, 1200)))

	// Camera: hard-coded resolver and a password sent in the clear.
	put(UDP(Camera, via("8.8.8.8"), 52000, 53, DNS("cam.example.cn", decode.TypeA)))
	put(UDP(via("8.8.8.8"), Camera, 53, 52000, DNS("cam.example.cn", decode.TypeA, A("cam.example.cn", "203.0.113.9", 60))))
	put(Conn(Camera, via("203.0.113.9"), 52001, 80, []byte("POST /login HTTP/1.1\r\nHost: cam.example.cn\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 23\r\n\r\nuser=a&password=hunter2"), []byte("HTTP/1.1 200 OK\r\n\r\n"))...)

	// An inbound SSH session to the NAS.
	put(Conn(via("198.51.100.7"), NAS, 40022, 22, []byte("SSH-2.0-client\r\n"), []byte("SSH-2.0-OpenSSH_9.9\r\n"))...)

	// Twenty minutes later a phone joins and then takes the printer's address.
	at = ScenarioStart.Add(20 * time.Minute)
	put(ARP(1, Phone, Router.IP), UDP(Phone, via("192.0.2.123"), 123, 123, append([]byte{0x23}, make([]byte, 47)...)))
	at = at.Add(time.Minute)
	put(ARP(2, Host{Phone.MAC, Printer.IP}, Router.IP))

	// The TV is heard first and looks like the owner of the extender's MAC.
	at = at.Add(time.Minute)
	mdns := mcast("224.0.0.251")
	put(ARP(1, TV, Router.IP))
	put(Conn(TV, via("198.51.100.40"), 53001, 443, TLSClientHello("tv.example.com"), make([]byte, 30000))...)
	put(UDP(TV, mdns, 5353, 5353, DNS("", 0, PTR("_airplay._tcp.local", "Living Room._airplay._tcp.local"),
		TXT("Living Room._airplay._tcp.local", "model=webOS TV"), A("living-room-tv.local", TV.IP.String(), 120))))
	at = at.Add(5 * time.Second)
	put(ARP(1, Extender, Router.IP), UDP(Extender, mdns, 5353, 5353, DNS("", 0,
		PTR("_mywifiext._tcp.local", "ext._mywifiext._tcp.local"), A("ext.local", Extender.IP.String(), 120))))
	put(Conn(TV, via("198.51.100.40"), 53002, 443, TLSClientHello("tv.example.com"), make([]byte, 5000))...)
	lease := map[uint8][]byte{53: {decode.DHCPRequest}, 12: []byte("kids-ipad"), 50: Tablet.IP.AsSlice()}
	put(UDP(Host{Extender.MAC, zero.IP}, bcast, 68, 67, DHCP(1, TabletMAC, netip.Addr{}, lease)))
	at = at.Add(time.Second)
	put(ARP(1, Tablet, Router.IP))
	put(Conn(Tablet, via("198.51.100.41"), 53003, 443, TLSClientHello("games.example.com"), make([]byte, 9000))...)
	return err
}
