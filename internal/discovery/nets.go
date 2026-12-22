package discovery

import (
	"net/netip"
	"slices"
	"sync/atomic"
)

// Nets knows which addresses are local. Lookups are lock-free; Learn must only
// be called from one goroutine.
type Nets struct {
	fixed  bool
	local  atomic.Pointer[[]netip.Prefix]
	onLink atomic.Pointer[[]netip.Prefix]
}

const maxLearnedNets = 16

var (
	linkLocal6 = netip.MustParsePrefix("fe80::/10")
	private    = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fc00::/7"), linkLocal6,
	}
)

// NewNets builds the local network set. configured comes from the user and may
// be empty; iface holds the prefixes assigned to the capture interface, which is
// empty on a mirror port. Without either, private address space is assumed.
func NewNets(configured, iface []netip.Prefix) *Nets {
	n := &Nets{fixed: len(configured) > 0}
	local := slices.Concat(configured, iface)
	if len(local) == 0 {
		local = private
	}
	onLink := iface
	if len(onLink) == 0 {
		onLink = local
	}
	local, onLink = withLinkLocal(local), withLinkLocal(onLink)
	n.local.Store(&local)
	n.onLink.Store(&onLink)
	return n
}

func withLinkLocal(ps []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range append(slices.Clone(ps), linkLocal6) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Learn adds an on-link prefix heard in a router advertisement.
func (n *Nets) Learn(p netip.Prefix) {
	l := *n.onLink.Load()
	// Shorter than /48 is implausible for a LAN and would swallow the internet.
	if n.fixed || p.Bits() < 48 || len(l) >= maxLearnedNets || slices.Contains(l, p) || p.Addr().IsMulticast() {
		return
	}
	l = append(slices.Clone(l), p)
	n.onLink.Store(&l)
	a := append(slices.Clone(*n.local.Load()), p)
	n.local.Store(&a)
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsLocal reports whether a belongs to the monitored network.
func (n *Nets) IsLocal(a netip.Addr) bool { return contains(*n.local.Load(), a) }

// IsOnLink reports whether a is directly reachable, so that the MAC address in
// a frame identifies its owner.
func (n *Nets) IsOnLink(a netip.Addr) bool { return contains(*n.onLink.Load(), a) }

// Local returns the current local prefixes.
func (n *Nets) Local() []netip.Prefix { return slices.Clone(*n.local.Load()) }
