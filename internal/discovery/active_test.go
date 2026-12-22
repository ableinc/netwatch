package discovery

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

func TestARPRequestMatchesReference(t *testing.T) {
	want := tp.ARP(1, a, b.IP)
	if got := ARPRequest(a.MAC, a.IP, b.IP); len(got) != 60 || !bytes.Equal(got[:len(want)], want) {
		t.Errorf("got %x\nwant %x", got, want)
	}
}

func TestProberStaysLocalAndPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sub := netip.MustParsePrefix("192.168.1.5/28")
		r := NewRegistry(time.Hour, 10)
		r.Observe(Sighting{Time: time.Now(), Source: "arp", MAC: a.MAC, IP: a.IP})
		r.Observe(Sighting{Time: time.Now(), Source: "arp", MAC: decode.MAC{2}, IP: netip.MustParseAddr("172.20.1.1")}) // outside the subnet
		var arps, pings []netip.Addr
		var dials []netip.AddrPort
		ctx, cancel := context.WithCancel(t.Context())
		p := &Prober{Config: config.Active{Interval: time.Hour, Rate: 10, MaxHosts: 100, Ping: true, TCPPorts: []int{22, 80}},
			Subnets: []netip.Prefix{sub, netip.MustParsePrefix("10.0.0.1/8")}, Registry: r, Log: slog.New(slog.DiscardHandler),
			ARP:     func(ip netip.Addr) error { arps = append(arps, ip); return nil },
			Ping:    func(ip netip.Addr) error { pings = append(pings, ip); return nil },
			Connect: func(_ context.Context, ap netip.AddrPort) bool { dials = append(dials, ap); return ap.Port() == 22 },
			Observe: func(_ context.Context, s Sighting) { r.Observe(s) },
		}
		start := time.Now()
		done := make(chan time.Duration, 1)
		go func() { p.sweep(ctx); done <- time.Since(start) }()
		took := <-done
		cancel()
		// 14 usable hosts minus ourselves, then one ping and two connects.
		if len(arps) != 13 || len(pings) != 1 || len(dials) != 2 {
			t.Errorf("%d ARP, %d ping, %d connect", len(arps), len(pings), len(dials))
		}
		for _, ip := range arps {
			if !sub.Contains(ip) || ip == sub.Addr() {
				t.Errorf("probed %s", ip)
			}
		}
		if took != 16*time.Second/10 {
			t.Errorf("16 probes at 10/s took %s", took)
		}
		if d, _ := r.Get(a.MAC.String()); len(d.Hints.Services) != 1 || d.Hints.Services[0] != "open tcp/22" {
			t.Errorf("services %v", d.Hints.Services)
		}
	})
}
