package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	a4 = tp.H("02:00:00:00:00:01", "192.168.1.10")
	b4 = tp.H("02:00:00:00:00:02", "8.8.8.8")
	a6 = tp.H("02:00:00:00:00:01", "2001:db8::10")
	b6 = tp.H("02:00:00:00:00:02", "2001:db8:1::1")
)

func TestFilter(t *testing.T) {
	dns4, web4 := tp.UDP(a4, b4, 5000, 53, nil), tp.TCP(b4, a4, 443, 6000, 0, 0, 0, nil)
	web6, arp := tp.TCP(a6, b6, 6000, 443, 0, 0, 0, nil), tp.ARP(1, a4, b4.IP)
	names := []string{"dns4", "web4", "web6", "arp"}
	frames := [][]byte{dns4, web4, web6, arp}
	tests := []struct{ expr, want string }{
		{"", "dns4 web4 web6 arp"},
		{"udp", "dns4"},
		{"tcp", "web4 web6"},
		{"port 443", "web4 web6"},
		{"dst port 443", "web6"},
		{"src port 443", "web4"},
		{"udp port 443", ""},
		{"host 8.8.8.8", "dns4 web4"},
		{"src host 8.8.8.8", "web4"},
		{"net 192.168.0.0/16 and not port 53", "web4"},
		{"dst net 2001:db8:1::/48", "web6"},
		{"net 0.0.0.0/0", "dns4 web4"},
		{"arp or (ip6 and tcp)", "web6 arp"},
		{"!(arp || ip6)", "dns4 web4"},
		{"ether host 02:00:00:00:00:02", "dns4 web4 web6"},
		{"not not udp", "dns4"},
	}
	for _, tt := range tests {
		prog, err := CompileFilter(tt.expr, decode.LinkEthernet, 65535)
		if err != nil {
			t.Errorf("%q: %v", tt.expr, err)
			continue
		}
		if _, err := bpf.Assemble(prog); err != nil {
			t.Errorf("%q: assemble: %v", tt.expr, err)
		}
		vm, err := bpf.NewVM(prog)
		if err != nil {
			t.Errorf("%q: %v", tt.expr, err)
			continue
		}
		got := ""
		for i, f := range frames {
			if n, err := vm.Run(f); err != nil {
				t.Errorf("%q: %v", tt.expr, err)
			} else if n > 0 {
				if got != "" {
					got += " "
				}
				got += names[i]
			}
		}
		if got != tt.want {
			t.Errorf("%q matched [%s], want [%s]", tt.expr, got, tt.want)
		}
	}
	for _, bad := range []string{"host", "port 99999", "(tcp", "tcp udp", "foo", "net 1.2.3.4", "tcp host 1.1.1.1", "and", "ether host zz"} {
		if _, err := CompileFilter(bad, decode.LinkEthernet, 1); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func FuzzFilter(f *testing.F) {
	f.Add("tcp port 80 and not (host 1.2.3.4 or net 10.0.0.0/8)")
	f.Fuzz(func(t *testing.T, s string) {
		prog, err := CompileFilter(s, decode.LinkEthernet, 100)
		if err != nil {
			return
		}
		if _, err := bpf.NewVM(prog); err != nil {
			t.Errorf("%q compiled to an invalid program: %v", s, err)
		}
	})
}

type collect struct{ frames []Frame }

func (c *collect) Frame(f Frame) { f.Data = bytes.Clone(f.Data); c.frames = append(c.frames, f) }
func (c *collect) Flush()        {}

func TestPcapRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPcapWriter(&buf, decode.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1700000000, 123456000)
	f := tp.UDP(a4, b4, 1, 53, []byte("x"))
	if err := w.Write(ts, 1500, f); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ts, 0, tp.ARP(1, a4, b4.IP)); err != nil {
		t.Fatal(err)
	}
	r, err := NewPcapReader(bytes.NewReader(buf.Bytes()), "udp")
	if err != nil {
		t.Fatal(err)
	}
	var c collect
	if err := r.Run(t.Context(), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.frames) != 1 || !bytes.Equal(c.frames[0].Data, f) || !c.frames[0].Time.Equal(ts) || c.frames[0].WireLen != 1500 {
		t.Errorf("got %+v", c.frames)
	}
}

// block assembles a TPACKET_V3 block the way the kernel lays it out.
func block(pkts ...struct {
	data []byte
	typ  byte
	vlan uint16
}) []byte {
	ne := binary.NativeEndian
	b := make([]byte, 1<<16)
	ne.PutUint32(b[blkNumPktsOff:], uint32(len(pkts)))
	ne.PutUint32(b[blkFirstPktOff:], 48)
	off := 48
	for i, p := range pkts {
		h := b[off:]
		const mac = 82
		size := (mac + len(p.data) + 15) &^ 15
		if i < len(pkts)-1 {
			ne.PutUint32(h, uint32(size))
		}
		ne.PutUint32(h[4:], 1700000000)
		ne.PutUint32(h[8:], 42)
		ne.PutUint32(h[12:], uint32(len(p.data)))
		ne.PutUint32(h[16:], 1500)
		ne.PutUint16(h[24:], mac)
		if p.vlan != 0 {
			ne.PutUint32(h[20:], statusVLANValid)
			ne.PutUint32(h[32:], uint32(p.vlan))
		}
		h[sllPktTypeOff] = p.typ
		copy(h[mac:], p.data)
		off += size
	}
	return b
}

func TestWalkBlock(t *testing.T) {
	type pkt = struct {
		data []byte
		typ  byte
		vlan uint16
	}
	b := block(pkt{[]byte("first"), 0, 0}, pkt{[]byte("second!"), packetOutgoing, 7}, pkt{[]byte("third"), 0, 0})
	var c collect
	walkBlock(b, false, c.Frame)
	if len(c.frames) != 3 || string(c.frames[1].Data) != "second!" || c.frames[1].VLAN != 7 || c.frames[2].WireLen != 1500 || c.frames[0].Time.Nanosecond() != 42 {
		t.Fatalf("got %+v", c.frames)
	}
	c = collect{}
	walkBlock(b, true, c.Frame)
	if len(c.frames) != 2 {
		t.Errorf("outgoing not skipped: %d frames", len(c.frames))
	}
	binary.NativeEndian.PutUint32(b[48+12:], 1<<30) // corrupt length must not panic
	walkBlock(b, false, func(Frame) {})
}
