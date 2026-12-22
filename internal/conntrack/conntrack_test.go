package conntrack

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func attr(typ uint16, data ...byte) []byte {
	b := make([]byte, 4, 8+len(data))
	binary.NativeEndian.PutUint16(b, uint16(4+len(data)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func tupleAttr(typ uint16, src, dst string, sport, dport uint16) []byte {
	s, d := netip.MustParseAddr(src).AsSlice(), netip.MustParseAddr(dst).AsSlice()
	ip := attr(1|0x8000, append(attr(1, s...), attr(2, d...)...)...)
	pr := append(attr(1, 6), attr(2, byte(sport>>8), byte(sport))...)
	pr = append(pr, attr(3, byte(dport>>8), byte(dport))...)
	return attr(typ|0x8000, append(ip, attr(2|0x8000, pr...)...)...)
}

func TestParse(t *testing.T) {
	entry := append([]byte{2, 0, 0, 0}, tupleAttr(1, "192.168.1.10", "93.184.216.34", 40000, 443)...)
	entry = append(entry, tupleAttr(2, "93.184.216.34", "198.51.100.2", 443, 61000)...)
	m := map[key]netip.Addr{}
	parse(entry, m)
	tbl := &Table{}
	tbl.m.Store(&generations{cur: m})
	wan, web := netip.MustParseAddrPort("198.51.100.2:61000"), netip.MustParseAddrPort("93.184.216.34:443")
	if a, ok := tbl.Original(6, wan, web); !ok || a != netip.MustParseAddr("192.168.1.10") {
		t.Errorf("Original = %v %v", a, ok)
	}
	if _, ok := tbl.Original(17, wan, web); ok {
		t.Error("protocol ignored")
	}
	plain := append([]byte{2, 0, 0, 0}, tupleAttr(1, "10.0.0.1", "10.0.0.2", 1, 2)...)
	plain = append(plain, tupleAttr(2, "10.0.0.2", "10.0.0.1", 2, 1)...)
	m = map[key]netip.Addr{}
	if parse(plain, m); len(m) != 0 {
		t.Error("untranslated connection recorded")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(append([]byte{2, 0, 0, 0}, tupleAttr(1, "192.168.1.10", "93.184.216.34", 40000, 443)...))
	f.Fuzz(func(t *testing.T, b []byte) { parse(b, map[key]netip.Addr{}) })
}
