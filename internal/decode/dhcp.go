package decode

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// DHCP message types.
const (
	DHCPDiscover = 1
	DHCPRequest  = 3
	DHCPAck      = 5
	DHCPNak      = 6
	DHCPInform   = 8
)

// DHCP is a decoded DHCPv4 message.
type DHCP struct {
	FromClient  bool
	Relayed     bool // a DHCP relay agent forwarded it from another segment
	Type        uint8
	ClientMAC   MAC
	ClientIP    netip.Addr // address in use by the client, if any
	YourIP      netip.Addr // address assigned by the server
	RequestedIP netip.Addr
	Hostname    string
	VendorClass string
	Params      []byte // option 55, a useful OS fingerprint
	DNSServers  []netip.Addr
}

// ParseDHCP decodes a BOOTP/DHCP payload.
func ParseDHCP(b []byte) (*DHCP, error) {
	if len(b) < 240 {
		return nil, ErrTruncated
	}
	if b[1] != 1 || b[2] != 6 || binary.BigEndian.Uint32(b[236:]) != 0x63825363 {
		return nil, errMalformed
	}
	d := &DHCP{FromClient: b[0] == 1, Relayed: nonZero4(b[24:28]).IsValid()}
	copy(d.ClientMAC[:], b[28:34])
	d.ClientIP = nonZero4(b[12:16])
	d.YourIP = nonZero4(b[16:20])
	for o := b[240:]; len(o) > 0; {
		code := o[0]
		if code == 255 {
			break
		}
		if code == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return d, ErrTruncated
		}
		v := o[2 : 2+int(o[1])]
		o = o[2+len(v):]
		switch code {
		case 6:
			for ; len(v) >= 4 && len(d.DNSServers) < 8; v = v[4:] {
				if a := nonZero4(v[:4]); a.IsValid() {
					d.DNSServers = append(d.DNSServers, a)
				}
			}
		case 12:
			d.Hostname = CleanText(v, 63)
		case 50:
			if len(v) == 4 {
				d.RequestedIP = nonZero4(v)
			}
		case 53:
			if len(v) == 1 {
				d.Type = v[0]
			}
		case 55:
			d.Params = slices.Clone(v)
		case 60:
			d.VendorClass = CleanText(v, 128)
		}
	}
	return d, nil
}

func nonZero4(b []byte) netip.Addr {
	a := netip.AddrFrom4([4]byte(b))
	if a.IsUnspecified() {
		return netip.Addr{}
	}
	return a
}
