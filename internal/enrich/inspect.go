package enrich

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/flows"
)

const (
	inspectPackets = 12   // payload packets examined per flow
	inspectBytes   = 4096 // bytes examined per packet
)

type service struct {
	name string
	enc  flows.Encryption
}

// Port-based guesses, replaced once payload says otherwise. Encryption is only
// stated where the protocol has no in-band upgrade to TLS.
var (
	tcpPorts = map[uint16]service{
		21: {"ftp", flows.EncNo}, 22: {"ssh", flows.EncYes}, 23: {"telnet", flows.EncNo}, 25: {"smtp", 0}, 53: {"dns", flows.EncNo},
		80: {"http", 0}, 110: {"pop3", 0}, 111: {"rpcbind", flows.EncNo}, 139: {"smb", 0}, 143: {"imap", 0}, 179: {"bgp", 0}, 389: {"ldap", 0},
		443: {"https", 0}, 445: {"smb", 0}, 465: {"smtps", 0}, 515: {"lpd", flows.EncNo}, 548: {"afp", 0}, 554: {"rtsp", 0}, 587: {"smtp", 0},
		631: {"ipp", 0}, 636: {"ldaps", 0}, 853: {"dot", 0}, 873: {"rsync", flows.EncNo}, 993: {"imaps", 0}, 995: {"pop3s", 0},
		1433: {"mssql", 0}, 1723: {"pptp", 0}, 1883: {"mqtt", 0}, 2049: {"nfs", 0}, 3306: {"mysql", 0}, 3389: {"rdp", 0}, 5060: {"sip", 0},
		5432: {"postgres", 0}, 5900: {"vnc", 0}, 6379: {"redis", 0}, 6667: {"irc", 0}, 8009: {"cast", 0}, 8080: {"http", 0}, 8883: {"mqtts", 0}, 9100: {"printer", flows.EncNo},
	}
	udpPorts = map[uint16]service{
		53: {"dns", flows.EncNo}, 67: {"dhcp", flows.EncNo}, 68: {"dhcp", flows.EncNo}, 69: {"tftp", flows.EncNo}, 123: {"ntp", flows.EncNo},
		137: {"netbios", flows.EncNo}, 138: {"netbios", flows.EncNo}, 161: {"snmp", 0}, 443: {"quic", 0}, 500: {"ipsec", flows.EncYes}, 514: {"syslog", flows.EncNo},
		546: {"dhcpv6", flows.EncNo}, 547: {"dhcpv6", flows.EncNo}, 1900: {"ssdp", flows.EncNo}, 3478: {"stun", 0}, 4500: {"ipsec", flows.EncYes},
		5060: {"sip", 0}, 5353: {"mdns", flows.EncNo}, 5355: {"llmnr", flows.EncNo}, 41641: {"tailscale", 0}, 51820: {"wireguard", flows.EncYes},
	}
	tlsNames = map[uint16]string{443: "https", 465: "smtps", 853: "dot", 993: "imaps", 995: "pop3s", 636: "ldaps", 8443: "https", 8883: "mqtts", 8009: "cast"}
)

// Inspector examines the first payload packets of one flow.
type Inspector struct {
	left  int
	hello []byte // buffered client TLS bytes until the ClientHello is complete
	next  uint32 // expected sequence number while buffering
	quic  *decode.QUICHello
	named bool
}

// Start classifies a new flow by port and attaches an inspector to it.
func Start(f *flows.Flow) {
	ports := tcpPorts
	switch f.Proto {
	case decode.ProtoTCP:
	case decode.ProtoUDP:
		ports = udpPorts
	default:
		f.App = flows.ProtoName(f.Proto)
		return
	}
	s, ok := ports[f.ServerPort]
	if !ok {
		s.name = "unknown"
	}
	f.App, f.Encrypted = s.name, s.enc
	f.Ext = &Inspector{left: inspectPackets}
}

// Inspect updates f from one of its packets.
func Inspect(f *flows.Flow, p *decode.Packet, fromClient bool) {
	in, _ := f.Ext.(*Inspector)
	if in == nil || len(p.Payload) == 0 {
		return
	}
	if in.left--; in.left < 0 {
		f.Ext = nil // releases any reassembly buffer
		return
	}
	b := p.Payload[:min(len(p.Payload), inspectBytes)]
	if f.Proto == decode.ProtoUDP {
		in.udp(f, b, fromClient)
		return
	}
	in.tcp(f, p, b, fromClient)
}

func (in *Inspector) udp(f *flows.Flow, b []byte, fromClient bool) {
	switch {
	case decode.IsQUICInitial(b):
		f.App, f.Encrypted = "quic", flows.EncYes
		if fromClient && !in.named {
			if in.quic == nil {
				in.quic = new(decode.QUICHello)
			}
			ch, err := in.quic.Add(b)
			if errors.Is(err, decode.ErrTruncated) {
				return
			}
			in.quic, in.named = nil, true
			setHello(f, ch)
		}
	case len(b) == 148 && binary.LittleEndian.Uint32(b) == 1, len(b) == 92 && binary.LittleEndian.Uint32(b) == 2:
		f.App, f.Encrypted = "wireguard", flows.EncYes
	case len(b) >= 20 && b[0] < 4 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442:
		f.App = "stun"
	case len(b) >= 13 && b[0] >= 20 && b[0] <= 23 && b[1] == 0xfe && b[2] >= 0xfd:
		f.App, f.Encrypted = "dtls", flows.EncYes
	case f.App == "snmp" && b[0] == 0x30 && len(b) > 5 && bytes.Contains(b[:5], []byte{2, 1, 0}),
		f.App == "snmp" && b[0] == 0x30 && len(b) > 7 && bytes.Contains(b[:7], []byte{2, 1, 1}):
		f.Encrypted = flows.EncNo // v1 and v2c; v3 may be encrypted
	}
}

func (in *Inspector) tcp(f *flows.Flow, p *decode.Packet, b []byte, fromClient bool) {
	if in.hello != nil {
		if fromClient {
			in.more(f, p, b)
		}
		return
	}
	if decode.IsTLSHandshake(b) {
		if name, ok := tlsNames[f.ServerPort]; ok {
			f.App = name
		} else {
			f.App = "tls"
		}
		f.Encrypted = flows.EncYes
		if fromClient && !in.named {
			in.hello, in.next = []byte{}, p.Seq
			in.more(f, p, b)
		}
		return
	}
	if f.Encrypted == flows.EncYes {
		return
	}
	switch {
	case bytes.HasPrefix(b, []byte("SSH-")):
		f.App, f.Encrypted = "ssh", flows.EncYes
		return
	case fromClient && httpMethod(b):
		f.App, f.Encrypted = "http", flows.EncNo
		if h := httpHost(b); h != "" {
			f.Domain, f.DomainSrc = h, "host"
		}
	case bytes.HasPrefix(b, []byte("HTTP/1.")):
		f.App, f.Encrypted = "http", flows.EncNo
	case fromClient && mqttConnect(b) > 0:
		f.App, f.Encrypted = "mqtt", flows.EncNo
	case fromClient && bytes.HasPrefix(b, []byte("\x13BitTorrent protocol")):
		f.App = "bittorrent"
	case bytes.HasPrefix(b, []byte("RTSP/1.")):
		f.App, f.Encrypted = "rtsp", flows.EncNo
	}
	if fromClient && f.Sensitive == "" {
		if s := Sensitive(b, f.App); s != "" {
			f.Sensitive, f.Encrypted = s, flows.EncNo
		}
	}
}

// more appends in-order client bytes until the ClientHello parses. A lost or
// reordered segment ends the attempt; the DNS name remains as a fallback.
func (in *Inspector) more(f *flows.Flow, p *decode.Packet, b []byte) {
	if p.Seq != in.next {
		if int32(p.Seq-in.next) > 0 {
			in.hello, in.named = nil, true
		}
		return
	}
	in.next += uint32(p.PayloadLen)
	in.hello = append(in.hello, b...)
	ch, err := decode.ParseTLSRecords(in.hello)
	// Bytes cut by the snap length leave a hole, so stop there too.
	if errors.Is(err, decode.ErrTruncated) && len(in.hello) < decode.MaxClientHello && len(b) == p.PayloadLen {
		return
	}
	in.hello, in.named = nil, true
	setHello(f, ch)
}

func setHello(f *flows.Flow, ch *decode.ClientHello) {
	if ch == nil {
		return
	}
	if ch.SNI != "" {
		f.Domain, f.DomainSrc = ch.SNI, "sni"
	}
	f.ALPN, f.ECH = strings.Join(ch.ALPN, ","), ch.ECH
}

func httpMethod(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if len(b) > len(m) && string(b[:len(m)]) == m {
			return true
		}
	}
	return false
}

func httpHost(b []byte) string {
	for range 32 {
		_, rest, ok := bytes.Cut(b, []byte("\r\n"))
		if !ok || len(rest) == 0 {
			return ""
		}
		b = rest
		if len(b) > 5 && bytes.EqualFold(b[:5], []byte("host:")) {
			v, _, _ := bytes.Cut(b[5:], []byte("\r\n"))
			v, _, _ = bytes.Cut(bytes.TrimSpace(v), []byte(":"))
			return decode.CleanHost(v)
		}
	}
	return ""
}

// mqttConnect returns the offset of the connect flags in an MQTT CONNECT, or 0.
func mqttConnect(b []byte) int {
	if len(b) < 12 || b[0] != 0x10 {
		return 0
	}
	i := 1
	for i < 5 && b[i]&0x80 != 0 {
		i++
	}
	i++ // past the remaining-length field
	for _, name := range []string{"\x00\x04MQTT", "\x00\x06MQIsdp"} {
		if len(b) > i+len(name)+1 && string(b[i:i+len(name)]) == name {
			return i + len(name) + 1
		}
	}
	return 0
}
