package discovery

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/decode"
)

// ProbeSockets are the send-only sockets used by active discovery. They must
// be opened before privileges are dropped.
type ProbeSockets struct {
	arp, icmp int
	ifindex   int
	mac       decode.MAC
	subnets   []netip.Prefix
	seq       uint16
}

// OpenProbeSockets opens the ARP socket and, if ping is set, an ICMP socket.
func OpenProbeSockets(ifi *net.Interface, subnets []netip.Prefix, ping bool) (*ProbeSockets, error) {
	if len(ifi.HardwareAddr) != 6 {
		return nil, fmt.Errorf("active discovery needs an Ethernet interface, %s is not", ifi.Name)
	}
	s := &ProbeSockets{icmp: -1, ifindex: ifi.Index, mac: decode.MAC(ifi.HardwareAddr), subnets: subnets}
	var err error
	// Protocol 0: the socket can send but receives nothing.
	if s.arp, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("opening ARP socket: %w", err)
	}
	if ping {
		// Unprivileged ping sockets depend on net.ipv4.ping_group_range.
		if s.icmp, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP); err != nil {
			s.icmp, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		}
		if err != nil {
			unix.Close(s.arp)
			return nil, fmt.Errorf("opening ICMP socket: %w", err)
		}
	}
	return s, nil
}

// ARP sends a who-has request from the interface address in target's subnet.
func (s *ProbeSockets) ARP(target netip.Addr) error {
	for _, p := range s.subnets {
		if p.Contains(target) {
			ll := &unix.SockaddrLinklayer{Ifindex: s.ifindex, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
			return unix.Sendto(s.arp, ARPRequest(s.mac, p.Addr(), target), 0, ll)
		}
	}
	return fmt.Errorf("%s is outside the local subnet", target)
}

// Ping sends an ICMP echo request.
func (s *ProbeSockets) Ping(target netip.Addr) error {
	s.seq++
	return unix.Sendto(s.icmp, EchoRequest(s.seq), unix.MSG_DONTWAIT, &unix.SockaddrInet4{Addr: target.As4()})
}

// Close closes the sockets.
func (s *ProbeSockets) Close() {
	unix.Close(s.arp)
	if s.icmp >= 0 {
		unix.Close(s.icmp)
	}
}
