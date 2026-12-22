package decode_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	. "github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	laptop = tp.H("a4:83:e7:00:00:01", "192.168.1.10")
	router = tp.H("00:11:32:00:00:fe", "192.168.1.1")
	lap6   = tp.H("a4:83:e7:00:00:01", "2001:db8:1::10")
	web6   = tp.H("00:11:32:00:00:fe", "2001:db8:ffff::1")
)

func TestDecodeTransport(t *testing.T) {
	vlan := tp.TCP(laptop, router, 1, 2, SYN, 7, 0, nil)
	vlan = slices.Concat(vlan[:12], []byte{0x81, 0, 0x20, 42}, vlan[12:])
	tests := []struct {
		name  string
		frame []byte
		check func(p *Packet) bool
	}{
		{"udp4", tp.UDP(laptop, router, 5000, 53, []byte("hello")), func(p *Packet) bool {
			return p.Proto == ProtoUDP && p.SrcPort == 5000 && p.DstPort == 53 && string(p.Payload) == "hello" && p.PayloadLen == 5 && p.Src == laptop.IP
		}},
		{"tcp6", tp.TCP(lap6, web6, 40000, 443, SYN|ACK, 99, 1, []byte("x")), func(p *Packet) bool {
			return p.Proto == ProtoTCP && p.TCPFlags == SYN|ACK && p.Seq == 99 && p.PayloadLen == 1 && p.Dst == web6.IP
		}},
		{"vlan", vlan, func(p *Packet) bool { return p.VLAN == 42 && p.DstPort == 2 && p.Seq == 7 }},
		{"arp", tp.ARP(1, laptop, router.IP), func(p *Packet) bool {
			return p.ARP.Op == 1 && p.ARP.SenderMAC == laptop.MAC && p.ARP.SenderIP == laptop.IP && p.ARP.TargetIP == router.IP
		}},
		{"padding is not payload", append(tp.UDP(laptop, router, 1, 2, []byte("a")), make([]byte, 20)...), func(p *Packet) bool {
			return p.PayloadLen == 1 && len(p.Payload) == 1
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Packet
			if err := Decode(tt.frame, LinkEthernet, &p); err != nil {
				t.Fatal(err)
			}
			if !tt.check(&p) {
				t.Errorf("unexpected decode: %+v", p)
			}
		})
	}
}

func TestDecodeSnaplenKeepsWireLength(t *testing.T) {
	f := tp.TCP(laptop, router, 1, 2, ACK, 7, 0, make([]byte, 1000))
	var p Packet
	if err := Decode(f[:100], LinkEthernet, &p); err != nil {
		t.Fatal(err)
	}
	if p.PayloadLen != 1000 || len(p.Payload) != 46 {
		t.Errorf("PayloadLen=%d captured=%d", p.PayloadLen, len(p.Payload))
	}
}

func TestDecodeEveryTruncation(t *testing.T) {
	for _, f := range [][]byte{
		tp.TCP(lap6, web6, 1, 2, SYN, 0, 0, []byte("abc")), tp.UDP(laptop, router, 1, 2, nil), tp.ARP(1, laptop, router.IP),
	} {
		for i := range f {
			var p Packet
			_ = Decode(f[:i], LinkEthernet, &p) // must not panic
			ShardHash(f[:i], LinkEthernet)
		}
	}
}

func TestShardHashSymmetric(t *testing.T) {
	pairs := [][2][]byte{
		{tp.TCP(laptop, router, 1234, 80, 0, 0, 0, nil), tp.TCP(router, laptop, 80, 1234, 0, 0, 0, nil)},
		{tp.UDP(lap6, web6, 1234, 443, nil), tp.UDP(web6, lap6, 443, 1234, nil)},
	}
	for _, p := range pairs {
		if a, b := ShardHash(p[0], LinkEthernet), ShardHash(p[1], LinkEthernet); a != b || a == 0 {
			t.Errorf("hash %x != %x", a, b)
		}
	}
}

func TestParseDNS(t *testing.T) {
	m, err := ParseDNS(tp.DNS("www.example.com", TypeA,
		tp.CNAME("www.example.com", "edge.cdn.net", 60), tp.A("edge.cdn.net", "93.184.216.34", 60),
		tp.A("edge.cdn.net", "2001:db8::5", 60), tp.TXT("t.local", "md=Printer 9", "x=1"), tp.SRV("p._ipp._tcp.local", "host.local", 631)))
	if err != nil {
		t.Fatal(err)
	}
	if !m.Response || m.Questions[0].Name != "www.example.com" || len(m.Records) != 5 {
		t.Fatalf("got %+v", m)
	}
	if m.Records[0].Target != "edge.cdn.net" || m.Records[1].Addr != netip.MustParseAddr("93.184.216.34") ||
		m.Records[2].Addr != netip.MustParseAddr("2001:db8::5") || m.Records[3].Text[0] != "md=Printer 9" || m.Records[4].Target != "host.local" {
		t.Errorf("records: %+v", m.Records)
	}
}

func TestParseDNSHostile(t *testing.T) {
	hdr := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
	for name, body := range map[string][]byte{
		"self pointer":    {0xc0, 12, 0, 1, 0, 1},
		"forward pointer": {0xc0, 20, 0, 1, 0, 1, 0, 0, 0, 0},
		"reserved label":  {0x80, 0, 0, 1, 0, 1},
		"label overrun":   {60, 'a', 'b'},
	} {
		if _, err := ParseDNS(append(slices.Clone(hdr), body...)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// Escape sequences in names must not survive.
	b := append(slices.Clone(hdr), 5, 'a', 0x1b, '[', 'm', 'b', 0, 0, 1, 0, 1)
	m, err := ParseDNS(b)
	if err != nil || strings.ContainsRune(m.Questions[0].Name, 0x1b) {
		t.Errorf("name %q err %v", m.Questions[0].Name, err)
	}
}

func TestParseDHCP(t *testing.T) {
	d, err := ParseDHCP(tp.DHCP(1, laptop.MAC, netip.Addr{}, map[uint8][]byte{
		53: {DHCPRequest}, 12: []byte("kitchen-pi"), 60: []byte("android-dhcp-14"), 55: {1, 3, 6}, 50: {192, 168, 1, 10}, 6: {1, 1, 1, 1, 8, 8, 8, 8}}))
	if err != nil {
		t.Fatal(err)
	}
	if !d.FromClient || d.Type != DHCPRequest || d.Hostname != "kitchen-pi" || d.VendorClass != "android-dhcp-14" ||
		d.RequestedIP != laptop.IP || !bytes.Equal(d.Params, []byte{1, 3, 6}) || len(d.DNSServers) != 2 || d.ClientMAC != laptop.MAC {
		t.Errorf("got %+v", d)
	}
}

func TestParseNDP(t *testing.T) {
	target := netip.MustParseAddr("fe80::1234").As16()
	na := append([]byte{136, 0, 0, 0, 0x20, 0, 0, 0}, target[:]...)
	na = append(append(na, 2, 1), laptop.MAC[:]...)
	var p Packet
	if err := Decode(tp.IP(lap6, web6, ProtoICMPv6, na, 2), LinkEthernet, &p); err != nil {
		t.Fatal(err)
	}
	n := ParseNDP(&p)
	if n == nil || n.Addr != netip.MustParseAddr("fe80::1234") || n.MAC != laptop.MAC || n.Router {
		t.Errorf("got %+v", n)
	}
	p.HopLimit = 64
	if ParseNDP(&p) != nil {
		t.Error("NDP accepted with a hop limit showing it was routed")
	}
}

func TestParseSSDPAndNBNS(t *testing.T) {
	s, err := ParseSSDP([]byte("NOTIFY * HTTP/1.1\r\nHOST: x\r\nServer: Linux UPnP/1.0 Sonos/80.1\r\nNT: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n"))
	if err != nil || s.Method != "NOTIFY" || s.Server != "Linux UPnP/1.0 Sonos/80.1" || !strings.Contains(s.Target, "ZonePlayer") {
		t.Errorf("got %+v, %v", s, err)
	}
	reg := []byte{0, 1, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1, 32}
	for _, c := range []byte("DESKTOP-42     \x00") {
		reg = append(reg, 'A'+c>>4, 'A'+c&15)
	}
	reg = append(reg, 0, 0, 0x20, 0, 1, 0xc0, 12, 0, 0x20, 0, 1, 0, 0, 0, 0, 0, 6, 0, 0, 192, 168, 1, 10)
	if got := ParseNBNS(reg); got != "DESKTOP-42" {
		t.Errorf("NBNS name %q", got)
	}
	reg[len(reg)-6] = 0x80 // group bit: a workgroup, not a machine
	if got := ParseNBNS(reg); got != "" {
		t.Errorf("group name reported as host: %q", got)
	}
}

func TestTLSClientHello(t *testing.T) {
	b := tp.TLSClientHello("Example.com", "h2", "http/1.1")
	ch, err := ParseTLSRecords(b)
	if err != nil || ch.SNI != "example.com" || !slices.Equal(ch.ALPN, []string{"h2", "http/1.1"}) {
		t.Fatalf("got %+v, %v", ch, err)
	}
	for i := range b {
		if _, err := ParseTLSRecords(b[:i]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("prefix %d: err = %v, want ErrTruncated", i, err)
		}
	}
	// The same message fragmented over two records.
	body := b[5:]
	split := slices.Concat([]byte{22, 3, 1, 0, 100}, body[:100], []byte{22, 3, 1, byte((len(body) - 100) >> 8), byte(len(body) - 100)}, body[100:])
	if ch, err := ParseTLSRecords(split); err != nil || ch.SNI != "example.com" {
		t.Errorf("fragmented: %+v, %v", ch, err)
	}
}

func TestQUICInitial(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	hello := tp.QUICClientHello("video.example.org")
	mid := len(hello) / 2

	var q QUICHello
	// Second half first, as Chrome does.
	if _, err := q.Add(tp.QUICInitial(dcid, 0, tp.CryptoFrame(mid, hello[mid:]))); !errors.Is(err, ErrTruncated) {
		t.Fatalf("first packet: %v", err)
	}
	ch, err := q.Add(tp.QUICInitial(dcid, 1, append([]byte{1}, tp.CryptoFrame(0, hello[:mid])...)))
	if err != nil || ch.SNI != "video.example.org" || !slices.Equal(ch.ALPN, []string{"h3"}) {
		t.Fatalf("got %+v, %v", ch, err)
	}

	bad := tp.QUICInitial(dcid, 0, tp.CryptoFrame(0, hello[:mid]))
	bad[len(bad)-1] ^= 1
	if _, err := new(QUICHello).Add(bad); err == nil || errors.Is(err, ErrTruncated) {
		t.Errorf("tampered packet: err = %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(tp.TCP(laptop, router, 1, 2, SYN, 0, 0, []byte("a")))
	f.Add(tp.UDP(lap6, web6, 1, 2, []byte("a")))
	f.Add(tp.ARP(2, laptop, router.IP))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, l := range []LinkType{LinkEthernet, LinkRaw} {
			var p Packet
			if Decode(b, l, &p) == nil && len(p.Payload) > 0 && p.PayloadLen < 0 {
				t.Error("negative payload length")
			}
			ParseNDP(&p)
			ShardHash(b, l)
		}
	})
}

func checkName(t *testing.T, s string) {
	if len(s) > 255 || strings.ContainsAny(s, "\x00\x1b\n\r") {
		t.Errorf("unsafe name %q", s)
	}
}

func FuzzDNS(f *testing.F) {
	f.Add(tp.DNS("a.example", TypeA, tp.A("a.example", "1.2.3.4", 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, _ := ParseDNS(b); m != nil {
			for _, r := range m.Records {
				checkName(t, r.Name)
				checkName(t, r.Target)
			}
		}
	})
}

func FuzzMDNS(f *testing.F) {
	f.Add(tp.DNS("", 0, tp.PTR("_ipp._tcp.local", "x._ipp._tcp.local"), tp.SRV("x._ipp._tcp.local", "h.local", 1), tp.TXT("x._ipp._tcp.local", "ty=a")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, _ := ParseDNS(b); m != nil {
			for _, r := range m.Records {
				for _, s := range r.Text {
					checkName(t, s)
				}
			}
		}
		ParseNBNS(b)
		_, _ = ParseSSDP(b)
	})
}

func FuzzDHCP(f *testing.F) {
	f.Add(tp.DHCP(1, laptop.MAC, laptop.IP, map[uint8][]byte{53: {1}, 12: []byte("h"), 6: {1, 1, 1, 1}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if d, _ := ParseDHCP(b); d != nil {
			checkName(t, d.Hostname)
			checkName(t, d.VendorClass)
		}
	})
}

func FuzzTLSClientHello(f *testing.F) {
	f.Add(tp.TLSClientHello("a.example", "h2"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if ch, err := ParseTLSRecords(b); err == nil {
			checkName(t, ch.SNI)
		}
		_, _ = ParseClientHello(b)
	})
}

func FuzzQUIC(f *testing.F) {
	hello := tp.QUICClientHello("a.example")
	f.Add(tp.QUICInitial([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, tp.CryptoFrame(0, hello[:min(1000, len(hello))])), false)
	f.Add(tp.CryptoFrame(0, hello), true)
	f.Fuzz(func(t *testing.T, b []byte, asFrames bool) {
		if asFrames { // reach the frame parser behind the AEAD
			b = tp.QUICInitial([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, b[:min(len(b), 4000)])
		}
		var q QUICHello
		_, _ = q.Add(b)
		_, _ = q.Add(b)
	})
}

func BenchmarkDecodeTCP(b *testing.B) {
	f := tp.TCP(laptop, router, 1234, 443, ACK, 0, 0, make([]byte, 1400))
	b.SetBytes(int64(len(f)))
	b.ReportAllocs()
	var p Packet
	for b.Loop() {
		_ = Decode(f, LinkEthernet, &p)
	}
}
