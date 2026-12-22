package flows

import (
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var (
	client = tp.H("02:00:00:00:00:01", "192.168.1.10")
	server = tp.H("02:00:00:00:00:02", "93.184.216.34")
	t0     = time.Unix(1700000000, 0)
	cfg    = Config{Max: 100, IdleTimeout: time.Minute, TCPIdle: 5 * time.Minute, ActiveTimeout: 30 * time.Second}
)

type harness struct {
	*Table
	out []Export
}

func newHarness(c Config) *harness { return &harness{Table: NewTable(c)} }
func (h *harness) emit(e Export)   { h.out = append(h.out, e) }

func (h *harness) feed(t testing.TB, at time.Time, frames ...[]byte) (f *Flow) {
	t.Helper()
	for _, b := range frames {
		p := decode.Packet{Time: at, WireLen: len(b)}
		if err := decode.Decode(b, decode.LinkEthernet, &p); err != nil {
			t.Fatal(err)
		}
		f, _, _ = h.Update(&p, h.emit)
	}
	return f
}

func TestTCPLifecycle(t *testing.T) {
	h := newHarness(cfg)
	frames := tp.Conn(client, server, 40000, 80, []byte("GET /"), make([]byte, 3000))
	states := []string{StateSynSent, StateSynRecv, StateEstablished}
	for i, want := range states {
		if f := h.feed(t, t0, frames[i]); f.State != want {
			t.Errorf("packet %d: state %s, want %s", i, f.State, want)
		}
	}
	f := h.feed(t, t0, frames[3:]...)
	if f.State != StateClosed || h.Len() != 1 || f.Client != client.IP || f.ServerPort != 80 || f.Retrans != 0 {
		t.Fatalf("flow %+v", f)
	}
	var total uint64
	for _, b := range frames {
		total += uint64(len(b))
	}
	if f.BytesIn+f.BytesOut != total || f.BytesIn < 3000 || f.PktsIn+f.PktsOut != uint64(len(frames)) {
		t.Errorf("bytes in=%d out=%d total=%d", f.BytesIn, f.BytesOut, total)
	}
	// Reusing the ports starts a new flow.
	id := f.ID
	if f := h.feed(t, t0.Add(time.Second), frames[0]); f.ID == id || len(h.out) != 1 || !h.out[0].Final {
		t.Errorf("port reuse: id %d, exports %d", f.ID, len(h.out))
	}
}

func TestRetransmitHint(t *testing.T) {
	h := newHarness(cfg)
	seg := func(seq uint32, n int) []byte {
		return tp.TCP(client, server, 40000, 80, decode.ACK, seq, 1, make([]byte, n))
	}
	f := h.feed(t, t0, seg(100, 50), seg(150, 50), seg(100, 50), seg(200, 50), seg(249, 1))
	if f.Retrans != 1 {
		t.Errorf("retransmits = %d, want 1", f.Retrans)
	}
	// Sequence wrap-around is progress, not a retransmission.
	h = newHarness(cfg)
	if f := h.feed(t, t0, seg(1<<32-50, 50), seg(0, 50)); f.Retrans != 0 {
		t.Errorf("wrap counted as retransmit")
	}
}

func TestOrientationMidStream(t *testing.T) {
	tests := []struct {
		sport, dport uint16
		flags        uint8
		clientIsSrc  bool
	}{
		{443, 50000, decode.ACK, false},
		{50000, 443, decode.ACK, true},
		{8080, 50000, decode.ACK, false},
		{50000, 40000, decode.SYN | decode.ACK, false},
	}
	for _, tt := range tests {
		f := newHarness(cfg).feed(t, t0, tp.TCP(client, server, tt.sport, tt.dport, tt.flags, 1, 1, nil))
		if (f.Client == client.IP) != tt.clientIsSrc {
			t.Errorf("%d->%d flags %x: client %v", tt.sport, tt.dport, tt.flags, f.Client)
		}
	}
}

func TestTimeouts(t *testing.T) {
	h := newHarness(cfg)
	u := tp.UDP(client, server, 41000, 9999, make([]byte, 58)) // 100 bytes on the wire
	h.feed(t, t0, u)
	h.Sweep(t0.Add(4*time.Second), h.emit)
	if len(h.out) != 0 {
		t.Fatal("exported too early")
	}
	h.Sweep(t0.Add(5*time.Second), h.emit)
	h.Sweep(t0.Add(34*time.Second), h.emit)
	h.feed(t, t0.Add(40*time.Second), u, u)
	h.Sweep(t0.Add(70*time.Second), h.emit)
	h.Sweep(t0.Add(100*time.Second), h.emit)
	if len(h.out) != 3 || h.Len() != 0 {
		t.Fatalf("%d exports, %d flows left", len(h.out), h.Len())
	}
	a, b, c := h.out[0], h.out[1], h.out[2]
	if !a.First || a.Final || a.DBytesOut != 100 || b.First || b.DBytesOut != 200 || b.BytesOut != 300 || !c.Final || c.DBytesOut != 0 {
		t.Errorf("exports: %+v\n%+v\n%+v", a, b, c)
	}
}

func TestEvictionIsLRUAndBounded(t *testing.T) {
	c := cfg
	c.Max = 3
	h := newHarness(c)
	pkt := func(port uint16) []byte { return tp.UDP(client, server, 40000+port, 9999, nil) }
	h.feed(t, t0, pkt(1), pkt(2), pkt(3), pkt(1), pkt(4))
	if h.Len() != 3 || h.Evicted.Load() != 1 || len(h.out) != 1 || h.out[0].ClientPort != 40002 {
		t.Fatalf("len %d evicted %d out %+v", h.Len(), h.Evicted.Load(), h.out)
	}
	h.Drain(h.emit)
	if h.Len() != 0 || len(h.out) != 4 {
		t.Errorf("drain left %d, exported %d", h.Len(), len(h.out))
	}
}

func BenchmarkUpdate(b *testing.B) {
	c := cfg
	c.Max = 65536
	tbl := NewTable(c)
	pkts := make([]decode.Packet, 10000)
	for i := range pkts {
		f := tp.TCP(client, server, uint16(i), 443, decode.ACK, 0, 0, make([]byte, 100))
		pkts[i] = decode.Packet{Time: t0, WireLen: len(f)}
		_ = decode.Decode(f, decode.LinkEthernet, &pkts[i])
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		tbl.Update(&pkts[i%len(pkts)], func(Export) {})
		i++
	}
}

// The full per-packet hot path: decode plus flow accounting.
func BenchmarkDecodeAndUpdate(b *testing.B) {
	c := cfg
	c.Max = 65536
	tbl := NewTable(c)
	frames := make([][]byte, 10000)
	for i := range frames {
		frames[i] = tp.TCP(client, server, uint16(i), 443, decode.ACK, 0, 0, make([]byte, 1400))
	}
	b.SetBytes(int64(len(frames[0])))
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		f := frames[i%len(frames)]
		p := decode.Packet{Time: t0, WireLen: len(f)}
		_ = decode.Decode(f, decode.LinkEthernet, &p)
		tbl.Update(&p, func(Export) {})
		i++
	}
}
