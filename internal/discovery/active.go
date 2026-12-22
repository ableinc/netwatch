package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/decode"
)

// Prober optionally asks local hosts to identify themselves. It only ever
// targets the IPv4 subnets of the capture interface, at a fixed low rate.
// Replies are picked up by the passive capture path.
type Prober struct {
	Config   config.Active
	Subnets  []netip.Prefix // interface prefixes, host address included
	Registry *Registry
	Log      *slog.Logger

	ARP     func(target netip.Addr) error // send a who-has request
	Ping    func(target netip.Addr) error // send an echo request; may be nil
	Connect func(ctx context.Context, target netip.AddrPort) bool
	Observe func(context.Context, Sighting)
}

// Run sweeps at the configured interval until ctx ends.
func (p *Prober) Run(ctx context.Context) {
	tick := time.NewTicker(p.Config.Interval)
	defer tick.Stop()
	for {
		p.sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (p *Prober) sweep(ctx context.Context) {
	pace := time.NewTicker(time.Second / time.Duration(p.Config.Rate))
	defer pace.Stop()
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-pace.C:
			return true
		}
	}
	for _, sub := range p.Subnets {
		targets, err := hosts(sub, p.Config.MaxHosts)
		if err != nil {
			p.Log.Warn("active discovery skipped a subnet", "subnet", sub, "err", err)
			continue
		}
		for _, ip := range targets {
			if !wait() {
				return
			}
			if err := p.ARP(ip); err != nil {
				p.Log.Warn("sending ARP request", "target", ip, "err", err)
				return
			}
		}
	}
	// Ping and TCP probes only go to devices already known to be there.
	for _, d := range p.Registry.List() {
		if !d.Online || d.Self {
			continue
		}
		for _, a := range d.Addrs {
			if !p.inSubnet(a.IP) {
				continue
			}
			if p.Config.Ping && p.Ping != nil {
				if !wait() {
					return
				}
				if err := p.Ping(a.IP); err != nil {
					p.Log.Debug("sending ping", "target", a.IP, "err", err)
				}
			}
			for _, port := range p.Config.TCPPorts {
				if !wait() {
					return
				}
				if p.Connect(ctx, netip.AddrPortFrom(a.IP, uint16(port))) {
					p.Observe(ctx, Sighting{Time: time.Now(), Source: "probe", IP: a.IP, Services: []string{"open tcp/" + strconv.Itoa(port)}})
				}
			}
		}
	}
}

func (p *Prober) inSubnet(a netip.Addr) bool {
	for _, s := range p.Subnets {
		if a.Is4() && s.Contains(a) {
			return true
		}
	}
	return false
}

// hosts lists the usable IPv4 addresses of a subnet except the host itself.
func hosts(p netip.Prefix, limit int) ([]netip.Addr, error) {
	if !p.Addr().Is4() || p.Bits() >= 31 {
		return nil, nil
	}
	if n := 1<<(32-p.Bits()) - 2; n > limit {
		return nil, fmt.Errorf("%d hosts exceed discovery.active.max_hosts (%d)", n, limit)
	}
	var out []netip.Addr
	// Skips the network address first and the broadcast address last.
	for a := p.Masked().Addr().Next(); p.Contains(a.Next()); a = a.Next() {
		if a != p.Addr() {
			out = append(out, a)
		}
	}
	return out, nil
}

// ARPRequest builds a broadcast who-has frame.
func ARPRequest(src decode.MAC, srcIP, target netip.Addr) []byte {
	b := make([]byte, 0, 60)
	b = append(b, 255, 255, 255, 255, 255, 255)
	b = append(b, src[:]...)
	b = append(b, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	b = append(b, src[:]...)
	b = append(b, srcIP.AsSlice()...)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = append(b, target.AsSlice()...)
	return b[:60]
}

// EchoRequest builds an ICMPv4 echo request.
func EchoRequest(seq uint16) []byte {
	b := []byte{8, 0, 0, 0, 'n', 'w', byte(seq >> 8), byte(seq)}
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	sum = sum&0xffff + sum>>16
	binary.BigEndian.PutUint16(b[2:], ^uint16(sum+sum>>16))
	return b
}

// TCPConnect reports whether a full TCP connection could be made.
func TCPConnect(ctx context.Context, target netip.AddrPort) bool {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}
