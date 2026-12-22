package geoip

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

var ip = netip.MustParseAddr

func TestBuiltin(t *testing.T) {
	tab, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.DateOnly, Date()); err != nil {
		t.Error(err)
	}
	for _, tt := range []struct {
		ip, country string
		asn         uint32
	}{{"8.8.8.8", "US", 15169}, {"::ffff:8.8.8.8", "US", 15169}, {"140.82.112.3", "US", 36459}, {"2606:4700::6810:84e5", "US", 13335},
		{"192.168.1.1", "", 0}, {"0.0.0.0", "", 0}, {"255.255.255.255", "", 0}, {"::", "", 0}, {"fe80::1", "", 0}} {
		c, op := tab.Lookup(ip(tt.ip))
		if c != tt.country || op.ASN != tt.asn || (op.ASN != 0) != (op.Org != "") {
			t.Errorf("%s: %q %+v", tt.ip, c, op)
		}
	}
	if c, op := tab.Lookup(netip.Addr{}); c != "" || op != (Operator{}) {
		t.Error("invalid address resolved")
	}
}

func sample(t testing.TB) []byte {
	var b bytes.Buffer
	x, y := Operator{1, "X"}, Operator{2, "Y"}
	err := Write(&b, "2026-01-02",
		[]CountryRange{{ip("1.0.1.0"), ip("1.0.1.255"), "NL"}, {ip("1.0.0.0"), ip("1.0.0.255"), "DE"}, {ip("255.0.0.0"), ip("255.255.255.255"), "FR"},
			{ip("2001:db8::"), ip("2001:db8:0:1:7fff:ffff:ffff:ffff"), "NL"}, {ip("2001:db8:0:1:8000::"), ip("2001:db8:0:2:ffff:ffff:ffff:ffff"), "DE"}},
		[]OperatorRange{{ip("1.0.0.0"), ip("1.0.0.127"), x}, {ip("1.0.0.200"), ip("1.0.1.255"), y}})
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestRoundTrip(t *testing.T) {
	b := sample(t)
	if !bytes.Equal(b, sample(t)) {
		t.Error("output is not reproducible")
	}
	tab, err := Read(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		ip, country string
		asn         uint32
	}{{"0.255.255.255", "", 0}, {"1.0.0.0", "DE", 1}, {"1.0.0.127", "DE", 1}, {"1.0.0.128", "DE", 0}, {"1.0.0.200", "DE", 2}, {"1.0.1.0", "NL", 2},
		{"1.0.1.255", "NL", 2}, {"1.0.2.0", "", 0}, {"255.255.255.255", "FR", 0},
		{"2001:db7:ffff:ffff::", "", 0}, {"2001:db8::1", "NL", 0}, {"2001:db8:0:1::", "NL", 0}, {"2001:db8:0:2::", "DE", 0}, {"2001:db8:0:3::", "", 0}} {
		if c, op := tab.Lookup(ip(tt.ip)); c != tt.country || op.ASN != tt.asn {
			t.Errorf("%s: %q %+v", tt.ip, c, op)
		}
	}
	if Write(&bytes.Buffer{}, "", []CountryRange{{ip("1.0.0.0"), ip("1.0.0.9"), "NL"}, {ip("1.0.0.5"), ip("1.0.0.20"), "DE"}}, nil) == nil {
		t.Error("overlap accepted")
	}
	for n := range b {
		if _, err := Read(bytes.NewReader(b[:n])); err == nil {
			t.Fatalf("file cut at %d bytes accepted", n)
		}
	}
}

func BenchmarkLoad(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Load(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	tab, err := Load()
	if err != nil {
		b.Fatal(err)
	}
	a := ip("140.82.112.3")
	for b.Loop() {
		tab.Lookup(a)
	}
}
