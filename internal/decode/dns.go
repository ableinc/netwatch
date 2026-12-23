package decode

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS record types used by netwatch.
const (
	TypeA     = 1
	TypeCNAME = 5
	TypePTR   = 12
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSRV   = 33
)

const (
	maxDNSRecords = 256
	maxTXTStrings = 32
)

// DNSQuestion is one entry of the question section.
type DNSQuestion struct {
	Name string
	Type uint16
}

// DNSRecord is a resource record. Only the field matching Type is set.
type DNSRecord struct {
	Name   string
	Type   uint16
	TTL    uint32
	Addr   netip.Addr // A, AAAA
	Target string     // CNAME, PTR, SRV
	Text   []string   // TXT
}

// DNSMessage is a decoded DNS, mDNS or LLMNR message.
type DNSMessage struct {
	ID        uint16
	Response  bool
	Truncated bool // the full answer has to be asked for over TCP
	RCode     uint8
	Answers   int // size of the answer section, including types that are not in Records
	Questions []DNSQuestion
	Records   []DNSRecord // answer, authority and additional sections
}

// ParseDNS decodes a DNS message. A message cut short after the header yields
// the records that were complete along with ErrTruncated.
func ParseDNS(b []byte) (*DNSMessage, error) {
	if len(b) < 12 {
		return nil, ErrTruncated
	}
	flags := binary.BigEndian.Uint16(b[2:])
	m := &DNSMessage{ID: binary.BigEndian.Uint16(b), Response: flags&0x8000 != 0, Truncated: flags&0x0200 != 0, Answers: int(binary.BigEndian.Uint16(b[6:])), RCode: uint8(flags & 0xf)}
	if op := flags >> 11 & 0xf; op != 0 {
		return nil, errMalformed
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	rr := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	if qd > maxDNSRecords || rr > maxDNSRecords {
		return nil, errMalformed
	}
	off := 12
	for range qd {
		name, n, err := dnsName(b, off)
		if err != nil {
			return m, err
		}
		if n+4 > len(b) {
			return m, ErrTruncated
		}
		m.Questions = append(m.Questions, DNSQuestion{Name: name, Type: binary.BigEndian.Uint16(b[n:])})
		off = n + 4
	}
	for range rr {
		name, n, err := dnsName(b, off)
		if err != nil {
			return m, err
		}
		if n+10 > len(b) {
			return m, ErrTruncated
		}
		r := DNSRecord{Name: name, Type: binary.BigEndian.Uint16(b[n:]), TTL: binary.BigEndian.Uint32(b[n+4:])}
		data := n + 10
		end := data + int(binary.BigEndian.Uint16(b[n+8:]))
		if end > len(b) {
			return m, ErrTruncated
		}
		off = end
		switch r.Type {
		case TypeA:
			if end-data != 4 {
				continue
			}
			r.Addr = netip.AddrFrom4([4]byte(b[data:end]))
		case TypeAAAA:
			if end-data != 16 {
				continue
			}
			r.Addr = netip.AddrFrom16([16]byte(b[data:end])).Unmap()
		case TypeCNAME, TypePTR:
			if r.Target, _, err = dnsName(b, data); err != nil {
				continue
			}
		case TypeSRV:
			if end-data < 7 {
				continue
			}
			if r.Target, _, err = dnsName(b, data+6); err != nil {
				continue
			}
		case TypeTXT:
			for data < end && len(r.Text) < maxTXTStrings {
				l := int(b[data])
				data++
				if data+l > end {
					break
				}
				if l > 0 {
					r.Text = append(r.Text, CleanText(b[data:data+l], 255))
				}
				data += l
			}
		default:
			continue
		}
		m.Records = append(m.Records, r)
	}
	return m, nil
}

// dnsName reads a possibly compressed name at off and returns it with the
// offset just past it. Pointers must go strictly backwards, which bounds the
// work and rules out loops.
func dnsName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	next, limit := -1, off
	for {
		if off >= len(b) {
			return "", 0, ErrTruncated
		}
		l := int(b[off])
		switch l & 0xc0 {
		case 0x00:
			off++
			if l == 0 {
				if next < 0 {
					next = off
				}
				return sb.String(), next, nil
			}
			if off+l > len(b) {
				return "", 0, ErrTruncated
			}
			if sb.Len()+l+1 > 255 {
				return "", 0, errMalformed
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.WriteString(strings.ToLower(CleanText(b[off:off+l], 63)))
			off += l
		case 0xc0:
			if off+2 > len(b) {
				return "", 0, ErrTruncated
			}
			ptr := int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			if ptr >= limit {
				return "", 0, errMalformed
			}
			if next < 0 {
				next = off + 2
			}
			off, limit = ptr, ptr
		default:
			return "", 0, errMalformed
		}
	}
}
