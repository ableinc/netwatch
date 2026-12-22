package enrich

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/flows"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	t0 = time.Unix(1700000000, 0)
	c  = tp.H("02:00:00:00:00:01", "192.168.1.10")
	s  = tp.H("02:00:00:00:00:02", "93.184.216.34")
)

func run(t *testing.T, frames ...[]byte) *flows.Flow {
	t.Helper()
	tbl := flows.NewTable(flows.Config{Max: 10, IdleTimeout: time.Hour, TCPIdle: time.Hour, ActiveTimeout: time.Hour})
	var f *flows.Flow
	for _, b := range frames {
		p := decode.Packet{Time: t0, WireLen: len(b)}
		if err := decode.Decode(b, decode.LinkEthernet, &p); err != nil {
			t.Fatal(err)
		}
		var fromClient, isNew bool
		f, fromClient, isNew = tbl.Update(&p, func(flows.Export) {})
		if isNew {
			Start(f)
		}
		Inspect(f, &p, fromClient)
	}
	return f
}

func TestInspect(t *testing.T) {
	hello := tp.TLSClientHello("secure.example", "h2")
	if len(hello) < 1401 {
		t.Logf("ClientHello is %d bytes and fits one segment", len(hello))
	}
	mqtt := append([]byte{0x10, 20, 0, 4, 'M', 'Q', 'T', 'T', 4, 0xc2, 0, 60}, make([]byte, 10)...)
	tests := []struct {
		name                    string
		frames                  [][]byte
		app, domain, sens, encr string
	}{
		{"tls on 443", tp.Conn(c, s, 50000, 443, hello), "https", "secure.example", "", "yes"},
		{"tls on odd port", tp.Conn(c, s, 50000, 4444, hello), "tls", "secure.example", "", "yes"},
		{"http", tp.Conn(c, s, 50000, 80, []byte("GET / HTTP/1.1\r\nhOsT: Web.Example:8080\r\n\r\n")), "http", "web.example", "", "no"},
		{"basic auth", tp.Conn(c, s, 50000, 8000, []byte("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic Zm9v\r\n\r\n")), "http", "a", "password", "no"},
		{"ftp login", tp.Conn(c, s, 50000, 21, []byte("USER bob\r\n"), []byte("331\r\n"), []byte("PASS x\r\n")), "ftp", "", "login", "no"},
		{"ssh on odd port", tp.Conn(c, s, 50000, 2222, nil, []byte("SSH-2.0-x\r\n")), "ssh", "", "", "yes"},
		{"mqtt with password", tp.Conn(c, s, 50000, 1883, mqtt), "mqtt", "", "mqtt_password", "no"},
		{"unknown", tp.Conn(c, s, 50000, 4444, []byte{1, 2, 3}), "unknown", "", "", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := run(t, tt.frames...)
			if f.App != tt.app || f.Domain != tt.domain || f.Sensitive != tt.sens || f.Encrypted.String() != tt.encr {
				t.Errorf("app=%s domain=%s sensitive=%q encrypted=%s", f.App, f.Domain, f.Sensitive, f.Encrypted)
			}
		})
	}
}

func TestClientHelloAcrossSegments(t *testing.T) {
	hello := tp.TLSClientHello("split.example")
	seg := func(from, to int) []byte {
		return tp.TCP(c, s, 50000, 443, decode.ACK, 1+uint32(from), 1, hello[from:to])
	}
	n := len(hello)
	if f := run(t, seg(0, 100), seg(0, 100), seg(100, 300), seg(300, n)); f.Domain != "split.example" {
		t.Errorf("with a retransmission: domain %q", f.Domain)
	}
	if f := run(t, seg(0, 100), seg(300, n)); f.Domain != "" || f.Encrypted != flows.EncYes {
		t.Errorf("with a lost segment: %q %v", f.Domain, f.Encrypted)
	}
}

func TestSensitive(t *testing.T) {
	for in, want := range map[string]string{
		"POST /pay HTTP/1.1\r\n\r\ncard=4111 1111 1111 1111&x": "payment_card_number",
		"id=4111111111111112":  "", // bad check digit
		"n=41111111111111111":  "", // too long
		"{\"Password\": \"x\"": "password",
		"hello world":          "",
		"\x00\x01password=x":   "", // binary
	} {
		if got := Sensitive([]byte(in), "http"); got != want {
			t.Errorf("Sensitive(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzSensitive(f *testing.F) {
	f.Add([]byte("4111-1111 1111 1111"), "http")
	f.Fuzz(func(t *testing.T, b []byte, app string) { Sensitive(b, app); httpHost(b); mqttConnect(b) })
}

func TestDNSCache(t *testing.T) {
	msg := func(name, ip string, ttl uint32) *decode.DNSMessage {
		m, err := decode.ParseDNS(tp.DNS(name, decode.TypeA, tp.CNAME(name, "cdn.example", ttl), tp.A("cdn.example", ip, ttl)))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	other := netip.MustParseAddr("192.168.1.99")
	d := NewDNSCache(100)
	d.Add(c.IP, msg("one.example", "1.1.1.1", 60), t0)
	d.Add(other, msg("two.example", "1.1.1.1", 60), t0) // shared address
	ip := netip.MustParseAddr("1.1.1.1")
	for _, tt := range []struct {
		client netip.Addr
		at     time.Duration
		want   string
	}{
		{c.IP, 0, "one.example"}, {other, 0, "two.example"}, {netip.MustParseAddr("192.168.1.5"), 0, "two.example"},
		{c.IP, 5 * time.Minute, "one.example"}, {c.IP, time.Hour, ""},
	} {
		if got := d.Lookup(tt.client, ip, t0.Add(tt.at)); got != tt.want {
			t.Errorf("%s after %s: %q, want %q", tt.client, tt.at, got, tt.want)
		}
	}
	for i := range 5000 {
		d.Add(c.IP, msg("x.example", fmt.Sprintf("10.0.%d.%d", i>>8, i&255), 60), t0)
	}
	if d.Len() > 110 {
		t.Errorf("cache grew to %d", d.Len())
	}
}
