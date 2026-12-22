package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/bpf"

	"github.com/ableinc/netwatch/internal/decode"
)

// CompileFilter translates a subset of the tcpdump filter language to classic
// BPF. Supported: arp ip ip6 tcp udp icmp icmp6, [src|dst] host ADDR,
// [src|dst] net CIDR, [tcp|udp] [src|dst] port N, ether host MAC, combined with
// and, or, not and parentheses. An empty expression accepts everything.
// Matching frames are cut to snaplen bytes.
func CompileFilter(expr string, link decode.LinkType, snaplen int) ([]bpf.Instruction, error) {
	accept := bpf.RetConstant{Val: uint32(snaplen)}
	toks := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ", "&&", " and ", "||", " or ", "!", " not ").Replace(strings.ToLower(expr)))
	if len(toks) == 0 {
		return []bpf.Instruction{accept}, nil
	}
	if len(toks) > 256 {
		return nil, errors.New("filter: expression too long")
	}
	p := &filterParser{toks: toks}
	n, err := p.or()
	if err == nil && len(p.toks) > 0 {
		err = fmt.Errorf("unexpected %q", p.toks[0])
	}
	if err != nil {
		return nil, fmt.Errorf("filter: %w", err)
	}
	g := &filterGen{raw: link == decode.LinkRaw}
	if !g.raw {
		g.base = 14
	}
	yes, no := g.label(), g.label()
	n.gen(g, yes, no)
	g.place(yes)
	g.emit(accept)
	g.place(no)
	g.emit(bpf.RetConstant{Val: 0})
	if err := g.resolve(); err != nil {
		return nil, fmt.Errorf("filter: %w", err)
	}
	return g.code, nil
}

type filterNode interface {
	gen(g *filterGen, yes, no int)
}

type (
	andNode struct{ a, b filterNode }
	orNode  struct{ a, b filterNode }
	notNode struct{ a filterNode }
	// protoNode matches an EtherType, and an IP protocol unless ipProto is 0.
	protoNode struct {
		ether   uint16
		ipProto uint8
	}
	netNode struct {
		dir string
		pfx netip.Prefix
	}
	portNode struct {
		dir   string
		proto uint8 // 0 means TCP or UDP
		port  uint16
	}
	etherNode struct{ mac decode.MAC }
)

type filterParser struct{ toks []string }

func (p *filterParser) next() string {
	if len(p.toks) == 0 {
		return ""
	}
	t := p.toks[0]
	p.toks = p.toks[1:]
	return t
}

func (p *filterParser) accept(ts ...string) string {
	for _, t := range ts {
		if len(p.toks) > 0 && p.toks[0] == t {
			return p.next()
		}
	}
	return ""
}

func (p *filterParser) or() (filterNode, error) {
	a, err := p.and()
	for err == nil && p.accept("or") != "" {
		var b filterNode
		if b, err = p.and(); err == nil {
			a = orNode{a, b}
		}
	}
	return a, err
}

func (p *filterParser) and() (filterNode, error) {
	a, err := p.factor()
	for err == nil && p.accept("and") != "" {
		var b filterNode
		if b, err = p.factor(); err == nil {
			a = andNode{a, b}
		}
	}
	return a, err
}

func (p *filterParser) factor() (filterNode, error) {
	if p.accept("not") != "" {
		n, err := p.factor()
		return notNode{n}, err
	}
	if p.accept("(") != "" {
		n, err := p.or()
		if err == nil && p.accept(")") == "" {
			err = errors.New("missing )")
		}
		return n, err
	}
	return p.primitive()
}

func (p *filterParser) primitive() (filterNode, error) {
	switch p.accept("arp", "ip", "ip6", "icmp", "icmp6", "ether") {
	case "arp":
		return protoNode{ether: decode.EtherARP}, nil
	case "ip":
		return protoNode{ether: decode.EtherIPv4}, nil
	case "ip6":
		return protoNode{ether: decode.EtherIPv6}, nil
	case "icmp":
		return protoNode{decode.EtherIPv4, decode.ProtoICMP}, nil
	case "icmp6":
		return protoNode{decode.EtherIPv6, decode.ProtoICMPv6}, nil
	case "ether":
		if p.accept("host") == "" {
			return nil, errors.New(`expected "ether host MAC"`)
		}
		mac, err := decode.ParseMAC(p.next())
		return etherNode{mac}, err
	}
	var proto uint8
	switch p.accept("tcp", "udp") {
	case "tcp":
		proto = decode.ProtoTCP
	case "udp":
		proto = decode.ProtoUDP
	}
	dir := p.accept("src", "dst")
	kind := p.accept("host", "net", "port")
	if proto != 0 && kind != "port" {
		if dir != "" || kind != "" {
			return nil, errors.New("tcp and udp can only qualify a port")
		}
		return orNode{protoNode{decode.EtherIPv4, proto}, protoNode{decode.EtherIPv6, proto}}, nil
	}
	arg := p.next()
	switch kind {
	case "host":
		a, err := netip.ParseAddr(arg)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q", arg)
		}
		return netNode{dir, netip.PrefixFrom(a, a.BitLen())}, nil
	case "net":
		pfx, err := netip.ParsePrefix(arg)
		if err != nil {
			return nil, fmt.Errorf("invalid network %q", arg)
		}
		return netNode{dir, pfx.Masked()}, nil
	case "port":
		n, err := strconv.ParseUint(arg, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", arg)
		}
		return portNode{dir, proto, uint16(n)}, nil
	}
	if arg == "" {
		return nil, errors.New("unexpected end of expression")
	}
	return nil, fmt.Errorf("unknown keyword %q", arg)
}

// filterGen emits code with symbolic labels. Conditional jumps only skip over
// the unconditional ones that follow, so the 8-bit skip limit never matters.
type filterGen struct {
	raw    bool
	base   uint32 // offset of the IP header
	code   []bpf.Instruction
	jumps  map[int]int // instruction index -> label
	labels []int       // label -> instruction index
}

func (g *filterGen) label() int { g.labels = append(g.labels, -1); return len(g.labels) - 1 }
func (g *filterGen) place(l int) {
	g.labels[l] = len(g.code)
}
func (g *filterGen) emit(i ...bpf.Instruction) { g.code = append(g.code, i...) }

func (g *filterGen) jump(l int) {
	if g.jumps == nil {
		g.jumps = map[int]int{}
	}
	g.jumps[len(g.code)] = l
	g.emit(bpf.Jump{})
}

func (g *filterGen) branch(cond bpf.JumpTest, val uint32, yes, no int) {
	g.emit(bpf.JumpIf{Cond: cond, Val: val, SkipFalse: 1})
	g.jump(yes)
	g.jump(no)
}

func (g *filterGen) resolve() error {
	if len(g.code) > 4096 { // BPF_MAXINSNS
		return errors.New("expression too complex")
	}
	for i, l := range g.jumps {
		g.code[i] = bpf.Jump{Skip: uint32(g.labels[l] - i - 1)}
	}
	return nil
}

// etherType branches on the network protocol.
func (g *filterGen) etherType(et uint16, yes, no int) {
	if !g.raw {
		g.emit(bpf.LoadAbsolute{Off: 12, Size: 2})
		g.branch(bpf.JumpEqual, uint32(et), yes, no)
		return
	}
	version := uint32(0xff)
	switch et {
	case decode.EtherIPv4:
		version = 0x40
	case decode.EtherIPv6:
		version = 0x60
	}
	g.emit(bpf.LoadAbsolute{Off: 0, Size: 1}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0})
	g.branch(bpf.JumpEqual, version, yes, no)
}

func (n andNode) gen(g *filterGen, yes, no int) {
	mid := g.label()
	n.a.gen(g, mid, no)
	g.place(mid)
	n.b.gen(g, yes, no)
}

func (n orNode) gen(g *filterGen, yes, no int) {
	mid := g.label()
	n.a.gen(g, yes, mid)
	g.place(mid)
	n.b.gen(g, yes, no)
}

func (n notNode) gen(g *filterGen, yes, no int) { n.a.gen(g, no, yes) }

func (n protoNode) gen(g *filterGen, yes, no int) {
	if n.ipProto == 0 {
		g.etherType(n.ether, yes, no)
		return
	}
	ip := g.label()
	g.etherType(n.ether, ip, no)
	g.place(ip)
	off := g.base + 9
	if n.ether == decode.EtherIPv6 {
		off = g.base + 6
	}
	g.emit(bpf.LoadAbsolute{Off: off, Size: 1})
	g.branch(bpf.JumpEqual, uint32(n.ipProto), yes, no)
}

func (n netNode) gen(g *filterGen, yes, no int) {
	et, src, dst := uint16(decode.EtherIPv4), g.base+12, g.base+16
	if n.pfx.Addr().Is6() {
		et, src, dst = decode.EtherIPv6, g.base+8, g.base+24
	}
	match := g.label()
	g.etherType(et, match, no)
	g.place(match)
	if n.dir != "dst" {
		miss := no
		if n.dir == "" {
			miss = g.label()
		}
		n.compare(g, src, yes, miss)
		if n.dir == "src" {
			return
		}
		g.place(miss)
	}
	n.compare(g, dst, yes, no)
}

func (n netNode) compare(g *filterGen, off uint32, yes, no int) {
	addr, bits := n.pfx.Addr().AsSlice(), n.pfx.Bits()
	for ; bits > 0; bits, addr, off = bits-32, addr[4:], off+4 {
		mask := ^uint32(0)
		if bits < 32 {
			mask <<= 32 - bits
		}
		g.emit(bpf.LoadAbsolute{Off: off, Size: 4}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: mask})
		next := g.label()
		g.branch(bpf.JumpEqual, binary.BigEndian.Uint32(addr)&mask, next, no)
		g.place(next)
	}
	g.jump(yes)
}

func (n portNode) gen(g *filterGen, yes, no int) {
	v4, not4, v6 := g.label(), g.label(), g.label()
	g.etherType(decode.EtherIPv4, v4, not4)

	g.place(v4)
	g.emit(bpf.LoadAbsolute{Off: g.base + 9, Size: 1})
	n.checkProto(g, no)
	g.emit(bpf.LoadAbsolute{Off: g.base + 6, Size: 2}) // later fragments carry no ports
	first := g.label()
	g.branch(bpf.JumpBitsSet, 0x1fff, no, first)
	g.place(first)
	g.emit(bpf.LoadMemShift{Off: g.base})
	n.checkPorts(g, func(off uint32) bpf.Instruction { return bpf.LoadIndirect{Off: g.base + off, Size: 2} }, yes, no)

	g.place(not4)
	g.etherType(decode.EtherIPv6, v6, no)
	g.place(v6)
	g.emit(bpf.LoadAbsolute{Off: g.base + 6, Size: 1})
	n.checkProto(g, no)
	n.checkPorts(g, func(off uint32) bpf.Instruction { return bpf.LoadAbsolute{Off: g.base + 40 + off, Size: 2} }, yes, no)
}

func (n portNode) checkProto(g *filterGen, no int) {
	ok := g.label()
	if n.proto != 0 {
		g.branch(bpf.JumpEqual, uint32(n.proto), ok, no)
	} else {
		udp := g.label()
		g.branch(bpf.JumpEqual, decode.ProtoTCP, ok, udp)
		g.place(udp)
		g.branch(bpf.JumpEqual, decode.ProtoUDP, ok, no)
	}
	g.place(ok)
}

func (n portNode) checkPorts(g *filterGen, load func(uint32) bpf.Instruction, yes, no int) {
	if n.dir != "dst" {
		miss := no
		if n.dir == "" {
			miss = g.label()
		}
		g.emit(load(0))
		g.branch(bpf.JumpEqual, uint32(n.port), yes, miss)
		if n.dir == "src" {
			return
		}
		g.place(miss)
	}
	g.emit(load(2))
	g.branch(bpf.JumpEqual, uint32(n.port), yes, no)
}

func (n etherNode) gen(g *filterGen, yes, no int) {
	if g.raw {
		g.jump(no)
		return
	}
	hi, lo := uint32(binary.BigEndian.Uint16(n.mac[:2])), binary.BigEndian.Uint32(n.mac[2:])
	dst := g.label()
	for _, side := range []struct {
		off  uint32
		miss int
	}{{6, dst}, {0, no}} {
		if side.off == 0 {
			g.place(dst)
		}
		rest := g.label()
		g.emit(bpf.LoadAbsolute{Off: side.off, Size: 2})
		g.branch(bpf.JumpEqual, hi, rest, side.miss)
		g.place(rest)
		g.emit(bpf.LoadAbsolute{Off: side.off + 2, Size: 4})
		g.branch(bpf.JumpEqual, lo, yes, side.miss)
	}
}
