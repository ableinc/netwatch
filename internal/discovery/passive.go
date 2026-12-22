package discovery

import (
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/ableinc/netwatch/internal/decode"
)

// Extract derives sightings from discovery traffic. It returns false when the
// packet is not a discovery protocol. dns carries the message when the caller
// already parsed it.
func Extract(p *decode.Packet, nets *Nets, dns *decode.DNSMessage, emit func(Sighting)) bool {
	s := Sighting{Time: p.Time, MAC: p.SrcMAC}
	if p.EtherType == decode.EtherARP {
		s.Source, s.MAC = "arp", p.ARP.SenderMAC
		if nets.IsLocal(p.ARP.SenderIP) {
			s.IP = p.ARP.SenderIP // 0.0.0.0 in address probes is not local
		}
		emit(s)
		return true
	}
	if !p.IsIP() || p.Fragment {
		return false
	}
	if p.Proto == decode.ProtoICMPv6 {
		n := decode.ParseNDP(p)
		if n == nil {
			return false
		}
		s.Source, s.Router = "ndp", n.Router
		if !n.MAC.IsZero() {
			s.MAC = n.MAC
			if nets.IsLocal(n.Addr) {
				s.IP = n.Addr
			}
		}
		emit(s)
		return true
	}
	if p.Proto != decode.ProtoUDP {
		return false
	}
	if nets.IsOnLink(p.Src) {
		s.IP = p.Src
	}
	switch {
	case p.DstPort == 67 || p.DstPort == 68:
		d, err := decode.ParseDHCP(p.Payload)
		if err != nil {
			return true
		}
		s.Source = "dhcp"
		if d.FromClient {
			// A relay forwards with its own MAC; chaddr is always the client.
			s.MAC, s.IP = d.ClientMAC, d.ClientIP
			s.Name, s.VendorClass, s.DHCPParams = d.Hostname, d.VendorClass, hex.EncodeToString(d.Params)
		} else if d.Type == decode.DHCPAck && d.YourIP.IsValid() {
			s.MAC, s.IP = d.ClientMAC, d.YourIP
		} else {
			return true
		}
		if s.IP.IsValid() && !nets.IsLocal(s.IP) {
			s.IP = netip.Addr{}
		}
		emit(s)
	case p.SrcPort == 5353 && dns != nil:
		if dns.Response {
			s.Source = "mdns"
			mdns(&s, dns)
			emit(s)
		}
	case p.SrcPort == 5355 && dns != nil:
		if dns.Response && len(dns.Questions) == 1 && len(dns.Records) > 0 {
			s.Source, s.Name = "llmnr", dns.Questions[0].Name
			emit(s)
		}
	case p.DstPort == 1900 || p.SrcPort == 1900:
		if m, err := decode.ParseSSDP(p.Payload); err == nil {
			s.Source = "ssdp"
			if m.Method != "M-SEARCH" { // a search names what is wanted, not what we are
				s.Server = m.Server
				if strings.HasPrefix(m.Target, "urn:") {
					s.Services = []string{strings.ToLower(m.Target)}
				}
			}
			emit(s)
		}
	case p.SrcPort == 137 && p.DstPort == 137:
		s.Source, s.Name = "netbios", decode.ParseNBNS(p.Payload)
		if s.Name != "" {
			emit(s)
		}
	default:
		return false
	}
	return true
}

// mdns fills in the hostname, services and model from an mDNS response.
func mdns(s *Sighting, m *decode.DNSMessage) {
	for _, r := range m.Records {
		switch r.Type {
		case decode.TypeA, decode.TypeAAAA:
			// Only trust a record that names the sender itself, so reflectors
			// and proxies do not rename devices.
			if r.Addr == s.IP {
				s.Name = strings.TrimSuffix(r.Name, ".local")
			}
		case decode.TypePTR:
			if strings.HasSuffix(r.Name, "._tcp.local") || strings.HasSuffix(r.Name, "._udp.local") {
				s.Services = append(s.Services, strings.TrimSuffix(r.Name, ".local"))
			}
		case decode.TypeSRV:
			if i := strings.Index(r.Name, "._"); i >= 0 {
				s.Services = append(s.Services, strings.TrimSuffix(r.Name[i+1:], ".local"))
			}
		case decode.TypeTXT:
			for _, t := range r.Text {
				k, v, _ := strings.Cut(t, "=")
				switch strings.ToLower(k) {
				case "md", "model", "ty", "am", "usb_mdl":
					s.Model = v
				}
			}
		}
	}
}
