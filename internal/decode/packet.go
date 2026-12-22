// Package decode turns raw frames into structured packets. All input is
// untrusted: every parser is bounds-checked and must never panic.
package decode

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// LinkType is the kind of framing a capture source delivers.
type LinkType uint8

const (
	LinkEthernet LinkType = iota
	LinkRaw               // bare IP packets, e.g. tun devices
)

const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

const (
	EtherIPv4 = 0x0800
	EtherARP  = 0x0806
	EtherIPv6 = 0x86dd
)

// TCP flag bits.
const (
	FIN = 1 << iota
	SYN
	RST
	PSH
	ACK
)

// ErrTruncated is returned when a frame ends before its headers do.
var ErrTruncated = errors.New("truncated packet")

var errMalformed = errors.New("malformed packet")

// MAC is an Ethernet hardware address.
type MAC [6]byte

func (m MAC) String() string {
	var b [17]byte
	for i, v := range m {
		hex.Encode(b[i*3:], []byte{v})
		if i < 5 {
			b[i*3+2] = ':'
		}
	}
	return string(b[:])
}

// IsZero reports whether the address is unset.
func (m MAC) IsZero() bool { return m == MAC{} }

// IsMulticast reports whether the group bit is set (this includes broadcast).
func (m MAC) IsMulticast() bool { return m[0]&1 != 0 }

// IsLocal reports whether the address is locally administered, which is how
// phones and laptops mark a randomized MAC.
func (m MAC) IsLocal() bool { return m[0]&2 != 0 }

// ParseMAC parses the colon- or dash-separated form.
func ParseMAC(s string) (MAC, error) {
	var m MAC
	b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(s))
	if err != nil || len(b) != 6 {
		return m, errors.New("invalid MAC address: " + s)
	}
	copy(m[:], b)
	return m, nil
}

// ARP is a decoded IPv4-over-Ethernet ARP message.
type ARP struct {
	Op        uint16
	SenderMAC MAC
	SenderIP  netip.Addr
	TargetIP  netip.Addr
}

// Packet is a decoded frame. Payload aliases the frame buffer.
type Packet struct {
	Time    time.Time
	WireLen int

	HasMAC         bool
	SrcMAC, DstMAC MAC
	EtherType      uint16
	VLAN           uint16

	ARP ARP // valid when EtherType == EtherARP

	Src, Dst         netip.Addr
	Proto            uint8
	HopLimit         uint8
	Fragment         bool // non-first fragment: no transport header
	SrcPort, DstPort uint16

	TCPFlags uint8
	Seq      uint32

	ICMPType uint8

	Payload    []byte // captured transport payload, possibly cut by snaplen
	PayloadLen int    // transport payload length on the wire
}

// IsIP reports whether the packet has decoded IP addresses.
func (p *Packet) IsIP() bool { return p.Src.IsValid() }

// Decode parses data into p, overwriting it. It does not allocate.
func Decode(data []byte, link LinkType, p *Packet) error {
	*p = Packet{Time: p.Time, WireLen: p.WireLen, VLAN: p.VLAN}
	if link == LinkRaw {
		if len(data) == 0 {
			return ErrTruncated
		}
		switch data[0] >> 4 {
		case 4:
			p.EtherType = EtherIPv4
		case 6:
			p.EtherType = EtherIPv6
		default:
			return errMalformed
		}
		return p.network(data)
	}
	if len(data) < 14 {
		return ErrTruncated
	}
	p.HasMAC = true
	copy(p.DstMAC[:], data[0:6])
	copy(p.SrcMAC[:], data[6:12])
	p.EtherType = binary.BigEndian.Uint16(data[12:])
	data = data[14:]
	for range 2 { // 802.1Q and QinQ
		if p.EtherType != 0x8100 && p.EtherType != 0x88a8 {
			break
		}
		if len(data) < 4 {
			return ErrTruncated
		}
		p.VLAN = binary.BigEndian.Uint16(data) & 0x0fff
		p.EtherType = binary.BigEndian.Uint16(data[2:])
		data = data[4:]
	}
	return p.network(data)
}

func (p *Packet) network(data []byte) error {
	switch p.EtherType {
	case EtherIPv4:
		return p.ipv4(data)
	case EtherIPv6:
		return p.ipv6(data)
	case EtherARP:
		return p.arp(data)
	}
	return nil // other EtherTypes only carry MAC information
}

func (p *Packet) arp(b []byte) error {
	if len(b) < 28 {
		return ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint16(b[2:]) != EtherIPv4 || b[4] != 6 || b[5] != 4 {
		return errMalformed
	}
	p.ARP.Op = binary.BigEndian.Uint16(b[6:])
	copy(p.ARP.SenderMAC[:], b[8:14])
	p.ARP.SenderIP = netip.AddrFrom4([4]byte(b[14:18]))
	p.ARP.TargetIP = netip.AddrFrom4([4]byte(b[24:28]))
	return nil
}

func (p *Packet) ipv4(b []byte) error {
	if len(b) < 20 {
		return ErrTruncated
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:]))
	if b[0]>>4 != 4 || ihl < 20 {
		return errMalformed
	}
	if total == 0 { // segmentation offload leaves this unset
		total = len(b)
	}
	if total < ihl {
		return errMalformed
	}
	if len(b) < ihl {
		return ErrTruncated
	}
	p.HopLimit = b[8]
	p.Proto = b[9]
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
		p.Fragment = true
		p.PayloadLen = total - ihl
		return nil
	}
	return p.transport(b[ihl:min(len(b), total)], total-ihl)
}

func (p *Packet) ipv6(b []byte) error {
	if len(b) < 40 {
		return ErrTruncated
	}
	if b[0]>>4 != 6 {
		return errMalformed
	}
	total := int(binary.BigEndian.Uint16(b[4:]))
	next := b[6]
	p.HopLimit = b[7]
	src := netip.AddrFrom16([16]byte(b[8:24])).Unmap()
	dst := netip.AddrFrom16([16]byte(b[24:40])).Unmap()
	b = b[40:]
	if total == 0 {
		total = len(b)
	}
	b = b[:min(len(b), total)]
	p.Src, p.Dst = src, dst
	for range 8 { // bound the extension header chain
		switch next {
		case 0, 43, 60, 135: // hop-by-hop, routing, destination, mobility
			if len(b) < 8 {
				return ErrTruncated
			}
			n := (int(b[1]) + 1) * 8
			if len(b) < n {
				return ErrTruncated
			}
			next, b, total = b[0], b[n:], total-n
		case 44: // fragment
			if len(b) < 8 {
				return ErrTruncated
			}
			off := binary.BigEndian.Uint16(b[2:]) &^ 7
			next, b, total = b[0], b[8:], total-8
			if off != 0 {
				p.Proto, p.Fragment, p.PayloadLen = next, true, total
				return nil
			}
		default:
			p.Proto = next
			return p.transport(b, total)
		}
	}
	return errMalformed
}

// transport parses the L4 header. wire is the L4 length on the wire, which can
// exceed len(b) when the capture was cut by the snap length.
func (p *Packet) transport(b []byte, wire int) error {
	switch p.Proto {
	case ProtoTCP:
		if len(b) < 20 {
			return ErrTruncated
		}
		off := int(b[12]>>4) * 4
		if off < 20 || off > wire {
			return errMalformed
		}
		p.SrcPort = binary.BigEndian.Uint16(b)
		p.DstPort = binary.BigEndian.Uint16(b[2:])
		p.Seq = binary.BigEndian.Uint32(b[4:])
		p.TCPFlags = b[13] & 0x1f
		p.PayloadLen = wire - off
		if len(b) > off {
			p.Payload = b[off:]
		}
	case ProtoUDP:
		if len(b) < 8 {
			return ErrTruncated
		}
		p.SrcPort = binary.BigEndian.Uint16(b)
		p.DstPort = binary.BigEndian.Uint16(b[2:])
		p.PayloadLen = max(wire-8, 0)
		p.Payload = b[8:]
	case ProtoICMP, ProtoICMPv6:
		if len(b) < 4 {
			return ErrTruncated
		}
		p.ICMPType = b[0]
		p.PayloadLen = max(wire-4, 0)
		p.Payload = b[4:]
	default:
		p.PayloadLen = max(wire, 0)
		p.Payload = b
	}
	return nil
}

// ShardHash returns a hash that is identical for both directions of a flow. It
// looks at the raw frame only as far as needed to pick a worker.
func ShardHash(data []byte, link LinkType) uint32 {
	et := uint16(0)
	if link == LinkEthernet {
		if len(data) < 14 {
			return 0
		}
		et = binary.BigEndian.Uint16(data[12:])
		data = data[14:]
		for range 2 {
			if (et != 0x8100 && et != 0x88a8) || len(data) < 4 {
				break
			}
			et = binary.BigEndian.Uint16(data[2:])
			data = data[4:]
		}
	} else if len(data) > 0 {
		if data[0]>>4 == 4 {
			et = EtherIPv4
		} else {
			et = EtherIPv6
		}
	}
	var h uint32
	switch {
	case et == EtherIPv4 && len(data) >= 20:
		h = binary.BigEndian.Uint32(data[12:]) ^ binary.BigEndian.Uint32(data[16:])
		off := int(data[0]&0x0f) * 4
		if binary.BigEndian.Uint16(data[6:])&0x3fff == 0 {
			h ^= portHash(data, off, data[9])
		}
	case et == EtherIPv6 && len(data) >= 40:
		for i := 8; i < 40; i += 4 {
			h ^= binary.BigEndian.Uint32(data[i:])
		}
		h ^= portHash(data, 40, data[6])
	default:
		return 0
	}
	h *= 0x9e3779b1
	return h ^ h>>16
}

func portHash(b []byte, off int, proto uint8) uint32 {
	if (proto != ProtoTCP && proto != ProtoUDP) || len(b) < off+4 {
		return 0
	}
	return uint32(binary.BigEndian.Uint16(b[off:])^binary.BigEndian.Uint16(b[off+2:])) * 0x01000193
}
