package decode

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

// NDP is the subset of IPv6 neighbour discovery netwatch uses.
type NDP struct {
	Addr     netip.Addr     // address the link-layer option belongs to
	MAC      MAC            // zero if no link-layer option was present
	Router   bool           // sent by a router
	Prefixes []netip.Prefix // on-link prefixes from a router advertisement
}

// ParseNDP decodes router and neighbour discovery messages from an ICMPv6
// packet. It returns nil for anything else.
func ParseNDP(p *Packet) *NDP {
	// RFC 4861: a hop limit other than 255 means the message crossed a router.
	if p.Proto != ProtoICMPv6 || p.HopLimit != 255 {
		return nil
	}
	b := p.Payload // starts after type, code, checksum
	n := &NDP{Addr: p.Src}
	var want byte // option carrying the MAC for n.Addr
	switch p.ICMPType {
	case 133: // router solicitation
		want = 1
		if len(b) < 4 {
			return nil
		}
		b = b[4:]
	case 134: // router advertisement
		want, n.Router = 1, true
		if len(b) < 12 {
			return nil
		}
		b = b[12:]
	case 135: // neighbour solicitation
		want = 1
		if len(b) < 20 {
			return nil
		}
		b = b[20:]
	case 136: // neighbour advertisement: the target is what is being announced
		want = 2
		if len(b) < 20 {
			return nil
		}
		n.Router = b[0]&0x80 != 0
		n.Addr = netip.AddrFrom16([16]byte(b[4:20]))
		b = b[20:]
	default:
		return nil
	}
	for len(b) >= 8 {
		l := int(b[1]) * 8
		if l == 0 || l > len(b) {
			break
		}
		switch {
		case b[0] == want:
			copy(n.MAC[:], b[2:8])
		case b[0] == 3 && l == 32 && p.ICMPType == 134 && b[3]&0x80 != 0 && len(n.Prefixes) < 8:
			if pfx := netip.PrefixFrom(netip.AddrFrom16([16]byte(b[16:32])), int(b[2])); pfx.IsValid() {
				n.Prefixes = append(n.Prefixes, pfx.Masked())
			}
		}
		b = b[l:]
	}
	return n
}

// SSDP is a decoded SSDP announcement, search or response.
type SSDP struct {
	Method string // NOTIFY, M-SEARCH or RESPONSE
	Server string // SERVER or USER-AGENT
	Target string // NT or ST
}

// ParseSSDP decodes an SSDP datagram. The LOCATION URL is ignored on purpose:
// fetching it would not be passive.
func ParseSSDP(b []byte) (*SSDP, error) {
	line, rest, ok := bytes.Cut(b, []byte("\r\n"))
	if !ok {
		return nil, errMalformed
	}
	s := &SSDP{}
	switch {
	case bytes.HasPrefix(line, []byte("NOTIFY * HTTP/1.")):
		s.Method = "NOTIFY"
	case bytes.HasPrefix(line, []byte("M-SEARCH * HTTP/1.")):
		s.Method = "M-SEARCH"
	case bytes.HasPrefix(line, []byte("HTTP/1.1 200")):
		s.Method = "RESPONSE"
	default:
		return nil, errMalformed
	}
	for range 32 {
		line, rest, _ = bytes.Cut(rest, []byte("\r\n"))
		if len(line) == 0 {
			break
		}
		k, v, _ := bytes.Cut(line, []byte(":"))
		switch strings.ToUpper(string(bytes.TrimSpace(k[:min(len(k), 32)]))) {
		case "SERVER", "USER-AGENT":
			s.Server = CleanText(v, 200)
		case "NT", "ST":
			s.Target = CleanText(v, 200)
		}
	}
	return s, nil
}

// ParseNBNS returns the NetBIOS machine name a host claims for itself in a name
// registration, refresh or positive response, or "" if there is none.
func ParseNBNS(b []byte) string {
	if len(b) < 12 {
		return ""
	}
	flags := binary.BigEndian.Uint16(b[2:])
	response, op := flags&0x8000 != 0, flags>>11&0xf
	claim := !response && (op == 5 || op == 8 || op == 9 || op == 15)
	answer := response && op == 0 && flags&0xf == 0 && binary.BigEndian.Uint16(b[6:]) > 0
	if (!claim && !answer) || len(b) < 12+34 || b[12] != 32 {
		return ""
	}
	var raw [16]byte
	for i := range raw {
		hi, lo := b[13+2*i]-'A', b[14+2*i]-'A'
		if hi > 15 || lo > 15 {
			return ""
		}
		raw[i] = hi<<4 | lo
	}
	// Suffix 0x00 is the workstation name, but group (workgroup) names use it
	// as well; 0x20, the file server service, is always a unique machine name.
	if raw[15] != 0x00 && raw[15] != 0x20 {
		return ""
	}
	if claim && nbGroup(b) {
		return ""
	}
	return CleanText(raw[:15], 15)
}

// nbGroup reports whether the additional record of a claim has the group bit.
func nbGroup(b []byte) bool {
	const rr = 12 + 34 + 4 // header, encoded name, type and class
	// pointer(2) type(2) class(2) ttl(4) rdlen(2) flags(2)
	return len(b) >= rr+14 && b[rr]&0xc0 == 0xc0 && b[rr+12]&0x80 != 0
}
