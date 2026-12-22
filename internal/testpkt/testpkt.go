// Package testpkt builds synthetic frames for tests and fixtures.
package testpkt

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/ableinc/netwatch/internal/decode"
)

// Host is one end of a synthetic conversation.
type Host struct {
	MAC decode.MAC
	IP  netip.Addr
}

// H builds a Host from strings and panics on bad input.
func H(mac, ip string) Host {
	m, err := decode.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	return Host{m, netip.MustParseAddr(ip)}
}

var be = binary.BigEndian

// Ether prepends an Ethernet header.
func Ether(src, dst decode.MAC, etherType uint16, payload []byte) []byte {
	b := append([]byte{}, dst[:]...)
	b = append(b, src[:]...)
	b = be.AppendUint16(b, etherType)
	return append(b, payload...)
}

func checksum(sum uint32, b []byte) uint16 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(be.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// IP wraps an L4 segment in Ethernet and IPv4/IPv6, filling in the transport
// checksum at csum (or none if negative).
func IP(src, dst Host, proto uint8, l4 []byte, csum int) []byte {
	s, d := src.IP.AsSlice(), dst.IP.AsSlice()
	if csum >= 0 {
		sum := uint32(proto) + uint32(len(l4))
		if proto == decode.ProtoICMP {
			sum = 0
		} else {
			sum += uint32(^checksum(0, s)) + uint32(^checksum(0, d))
		}
		be.PutUint16(l4[csum:], checksum(sum, l4))
	}
	if src.IP.Is4() {
		h := []byte{0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, proto, 0, 0}
		h = append(append(h, s...), d...)
		be.PutUint16(h[2:], uint16(20+len(l4)))
		be.PutUint16(h[10:], checksum(0, h))
		return Ether(src.MAC, dst.MAC, decode.EtherIPv4, append(h, l4...))
	}
	h := []byte{0x60, 0, 0, 0, byte(len(l4) >> 8), byte(len(l4)), proto, 255}
	h = append(append(h, s...), d...)
	return Ether(src.MAC, dst.MAC, decode.EtherIPv6, append(h, l4...))
}

// UDP builds a UDP frame.
func UDP(src, dst Host, sport, dport uint16, payload []byte) []byte {
	b := be.AppendUint16(nil, sport)
	b = be.AppendUint16(b, dport)
	b = be.AppendUint16(b, uint16(8+len(payload)))
	b = append(b, 0, 0)
	return IP(src, dst, decode.ProtoUDP, append(b, payload...), 6)
}

// TCP builds a TCP frame.
func TCP(src, dst Host, sport, dport uint16, flags uint8, seq, ack uint32, payload []byte) []byte {
	b := be.AppendUint16(nil, sport)
	b = be.AppendUint16(b, dport)
	b = be.AppendUint32(b, seq)
	b = be.AppendUint32(b, ack)
	b = append(b, 5<<4, flags, 0xff, 0xff, 0, 0, 0, 0)
	return IP(src, dst, decode.ProtoTCP, append(b, payload...), 16)
}

// Conn builds the frames of a TCP connection: handshake, the given payloads
// (client first, then alternating; an empty payload skips a turn) and FINs.
func Conn(c, s Host, sport, dport uint16, payloads ...[]byte) [][]byte {
	cs, ss := uint32(1000), uint32(5000)
	out := [][]byte{
		TCP(c, s, sport, dport, decode.SYN, cs, 0, nil),
		TCP(s, c, dport, sport, decode.SYN|decode.ACK, ss, cs+1, nil),
		TCP(c, s, sport, dport, decode.ACK, cs+1, ss+1, nil),
	}
	cs, ss = cs+1, ss+1
	for i, p := range payloads {
		for len(p) > 0 {
			n := min(len(p), 1400)
			if i%2 == 0 {
				out = append(out, TCP(c, s, sport, dport, decode.PSH|decode.ACK, cs, ss, p[:n]))
				cs += uint32(n)
			} else {
				out = append(out, TCP(s, c, dport, sport, decode.PSH|decode.ACK, ss, cs, p[:n]))
				ss += uint32(n)
			}
			p = p[n:]
		}
	}
	return append(out,
		TCP(c, s, sport, dport, decode.FIN|decode.ACK, cs, ss, nil),
		TCP(s, c, dport, sport, decode.FIN|decode.ACK, ss, cs+1, nil),
		TCP(c, s, sport, dport, decode.ACK, cs+1, ss+1, nil))
}

// ARP builds an ARP frame. op is 1 for a request, 2 for a reply.
func ARP(op uint16, src Host, target netip.Addr) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, byte(op)}
	b = append(b, src.MAC[:]...)
	b = append(b, src.IP.AsSlice()...)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = append(b, target.AsSlice()...)
	return Ether(src.MAC, decode.MAC{255, 255, 255, 255, 255, 255}, decode.EtherARP, b)
}

func appendName(b []byte, name string) []byte {
	for l := range strings.SplitSeq(name, ".") {
		if l != "" {
			b = append(append(b, byte(len(l))), l...)
		}
	}
	return append(b, 0)
}

// RR is a resource record to encode.
type RR struct {
	Name string
	Type uint16
	TTL  uint32
	Data []byte
}

// A, PTR, CNAME, SRV and TXT build resource records. A also handles IPv6.
func A(name, ip string, ttl uint32) RR {
	a := netip.MustParseAddr(ip)
	if a.Is4() {
		return RR{name, decode.TypeA, ttl, a.AsSlice()}
	}
	return RR{name, decode.TypeAAAA, ttl, a.AsSlice()}
}

func PTR(name, target string) RR { return RR{name, decode.TypePTR, 120, appendName(nil, target)} }

func CNAME(name, target string, ttl uint32) RR {
	return RR{name, decode.TypeCNAME, ttl, appendName(nil, target)}
}

func SRV(name, target string, port uint16) RR {
	return RR{name, decode.TypeSRV, 120, appendName([]byte{0, 0, 0, 0, byte(port >> 8), byte(port)}, target)}
}

func TXT(name string, text ...string) RR {
	var b []byte
	for _, t := range text {
		b = append(append(b, byte(len(t))), t...)
	}
	return RR{name, decode.TypeTXT, 120, b}
}

// DNS encodes a message. With answers it is a response, otherwise a query.
func DNS(question string, qtype uint16, answers ...RR) []byte {
	flags, qd := uint16(0x0100), uint16(0)
	if len(answers) > 0 {
		flags = 0x8180
	}
	if question != "" {
		qd = 1
	}
	b := be.AppendUint16(nil, 0x1234)
	b = be.AppendUint16(b, flags)
	b = be.AppendUint16(b, qd)
	b = be.AppendUint16(b, uint16(len(answers)))
	b = append(b, 0, 0, 0, 0)
	if question != "" {
		b = appendName(b, question)
		b = be.AppendUint16(b, qtype)
		b = be.AppendUint16(b, 1)
	}
	for _, r := range answers {
		b = appendName(b, r.Name)
		b = be.AppendUint16(b, r.Type)
		b = be.AppendUint16(b, 1)
		b = be.AppendUint32(b, r.TTL)
		b = be.AppendUint16(b, uint16(len(r.Data)))
		b = append(b, r.Data...)
	}
	return b
}

// DHCP encodes a DHCP message. Options are raw code/value pairs.
func DHCP(op uint8, mac decode.MAC, yourIP netip.Addr, opts map[uint8][]byte) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = op, 1, 6
	if yourIP.IsValid() {
		copy(b[16:], yourIP.AsSlice())
	}
	copy(b[28:], mac[:])
	be.PutUint32(b[236:], 0x63825363)
	for code := range uint8(255) {
		if v, ok := opts[code]; ok {
			b = append(append(b, code, byte(len(v))), v...)
		}
	}
	return append(b, 255)
}

// TLSClientHello returns the first flight of a real crypto/tls client.
func TLSClientHello(sni string, alpn ...string) []byte {
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: sni, NextProtos: alpn}).Handshake()
		c.Close()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s, hdr); err != nil {
		panic(err)
	}
	body := make([]byte, be.Uint16(hdr[3:]))
	if _, err := io.ReadFull(s, body); err != nil {
		panic(err)
	}
	return append(hdr, body...)
}

// QUICClientHello returns the CRYPTO stream a real QUIC client would send.
func QUICClientHello(sni string) []byte {
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: sni, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
	defer q.Close()
	q.SetTransportParameters([]byte{})
	if err := q.Start(context.Background()); err != nil {
		panic(err)
	}
	for {
		switch e := q.NextEvent(); e.Kind {
		case tls.QUICWriteData:
			return append([]byte{}, e.Data...)
		case tls.QUICNoEvent:
			panic("no ClientHello produced")
		}
	}
}

// CryptoFrame encodes a QUIC CRYPTO frame.
func CryptoFrame(off int, data []byte) []byte {
	b := []byte{6}
	b = be.AppendUint16(b, uint16(off)|0x4000)
	b = be.AppendUint16(b, uint16(len(data))|0x4000)
	return append(b, data...)
}

// QUICInitial encrypts frames into a padded QUIC v1 client Initial packet. It
// is written independently of the decoder so tests check one against the other.
func QUICInitial(dcid []byte, pn uint8, frames []byte) []byte {
	expand := func(secret []byte, label string, n int) []byte {
		info := string([]byte{0, byte(n), byte(6 + len(label))}) + "tls13 " + label + "\x00"
		return must(hkdf.Expand(sha256.New, secret, info, n))
	}
	salt := []byte("\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a")
	secret := expand(must(hkdf.Extract(sha256.New, dcid, salt)), "client in", 32)
	aead := must(cipher.NewGCM(must(aes.NewCipher(expand(secret, "quic key", 16)))))
	iv, hp := expand(secret, "quic iv", 12), must(aes.NewCipher(expand(secret, "quic hp", 16)))

	if pad := 1162 - len(frames); pad > 0 {
		frames = append(append([]byte{}, frames...), make([]byte, pad)...)
	}
	hdr := []byte{0xc0, 0, 0, 0, 1, byte(len(dcid))}
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0) // empty SCID and token
	hdr = be.AppendUint16(hdr, uint16(1+len(frames)+aead.Overhead())|0x4000)
	hdr = append(hdr, pn)
	iv[11] ^= pn
	pkt := aead.Seal(append([]byte{}, hdr...), iv, frames, hdr)
	mask := make([]byte, 16)
	hp.Encrypt(mask, pkt[len(hdr)+3:len(hdr)+19])
	pkt[0] ^= mask[0] & 0x0f
	pkt[len(hdr)-1] ^= mask[1]
	return pkt
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
