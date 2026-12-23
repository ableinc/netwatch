package engine

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

var update = flag.Bool("update", false, "rewrite the pcap fixture and golden file")

func TestMain(m *testing.M) {
	code := m.Run()
	// The leak profile runs a GC and lists goroutines blocked forever.
	var buf bytes.Buffer
	p := pprof.Lookup("goroutineleak")
	if err := p.WriteTo(&buf, 1); err != nil || p.Count() > 0 {
		fmt.Fprintf(os.Stderr, "leaked goroutines (%v):\n%s", err, buf.String())
		code = 1
	}
	os.Exit(code)
}

func newEngine(t *testing.T, src capture.Source, replay bool, mod func(*Options)) *Engine {
	t.Helper()
	c := config.Default()
	c.StateDir = t.TempDir()
	st, err := store.Open(t.Context(), filepath.Join(c.StateDir, "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	o := Options{Config: &c, Source: src, Store: st, Replay: replay, Nets: discovery.NewNets(nil, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mod != nil {
		mod(&o)
	}
	e, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// describe renders everything the engine stored in a stable text form.
func describe(t *testing.T, s *store.Store) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	devs, err := s.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		fmt.Fprintf(&b, "device %s vendor=%q host=%q type=%q random=%v online=%v router=%v addrs=", d.ID, d.Vendor, d.Hostname, d.Type, d.RandomMAC, d.Online, d.Hints.Router)
		for _, a := range d.Addrs {
			fmt.Fprintf(&b, "%s ", a.IP)
		}
		b.WriteByte('\n')
	}
	fl, err := s.Flows(ctx, store.FlowQuery{})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(fl)
	for _, f := range fl {
		fmt.Fprintf(&b, "flow %s %s:%d > %s:%d %s app=%s enc=%s domain=%s/%s alpn=%s state=%s pkts=%d/%d retrans=%d sensitive=%q dev=%s>%s\n", f.Transport, f.Client, f.ClientPort, f.Server, f.ServerPort,
			f.Direction, f.App, f.Encrypted, f.Domain, f.DomainSrc, f.ALPN, f.State, f.PktsOut, f.PktsIn, f.Retrans, f.Sensitive, f.ClientDevice, f.ServerDevice)
	}
	for _, d := range devs {
		ls, _, err := s.Lookups(ctx, d.ID, store.LookupQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range ls {
			fmt.Fprintf(&b, "lookup %s %s types=%d %s %v times=%d\n", d.ID, l.Name, l.Types, l.Outcome, l.Answers, l.Times)
		}
	}
	as, err := s.Alerts(ctx, "", false, 100)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(as)
	for _, a := range as {
		fmt.Fprintf(&b, "alert %s %s %s %q\n", a.Time.Sub(tp.ScenarioStart).Round(time.Second), a.Kind, a.Severity, a.Title)
	}
	return b.String()
}

func TestReplayGolden(t *testing.T) {
	fixture, golden := filepath.Join("testdata", "home.pcap"), filepath.Join("testdata", "home.golden")
	if *update {
		var buf bytes.Buffer
		pw, err := capture.NewPcapWriter(&buf, decode.LinkEthernet)
		if err != nil {
			t.Fatal(err)
		}
		if err := tp.Scenario(pw.Write); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixture, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	src, err := capture.OpenPcap(fixture, "")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	e := newEngine(t, src, true, nil)
	if err := e.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := describe(t, e.Store())
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("output differs from %s; got:\n%s", golden, got)
	}
	if s := e.Status(); s.DecodeErrors+s.QueueDrops+s.ParserPanics+s.WriteErrors != 0 {
		t.Errorf("unexpected errors: %+v", s)
	}
	// The metadata-only promise: the password in the fixture is nowhere on disk.
	files, _ := filepath.Glob(filepath.Join(e.Config().StateDir, "n.db*"))
	for _, f := range files {
		if b, err := os.ReadFile(f); err != nil || bytes.Contains(b, []byte("hunter2")) {
			t.Errorf("%s contains payload (or %v)", f, err)
		}
	}
	// Byte totals must match the capture: rollups lose nothing.
	ctx := t.Context()
	var flowBytes, rolled uint64
	fl, _ := e.Store().Flows(ctx, store.FlowQuery{Filter: flows.Filter{Device: tp.Laptop.MAC.String()}})
	for _, f := range fl {
		flowBytes += f.BytesIn + f.BytesOut
	}
	pts, _ := e.Store().Rollup(ctx, tp.Laptop.MAC.String(), "d", time.Time{}, time.Now().AddDate(1, 0, 0))
	for _, p := range pts {
		rolled += p.BytesIn + p.BytesOut
	}
	if flowBytes != rolled || flowBytes < 20000 {
		t.Errorf("flows total %d bytes, rollups %d", flowBytes, rolled)
	}
}

// feed is a live source driven by the test.
type feed struct{ ch chan []byte }

func (f *feed) LinkType() decode.LinkType { return decode.LinkEthernet }
func (f *feed) Stats() capture.Stats      { return capture.Stats{} }
func (f *feed) Close() error              { return nil }
func (f *feed) Run(ctx context.Context, h capture.Handler) error {
	for {
		select {
		case b := <-f.ch:
			h.Frame(capture.Frame{Data: b, Time: time.Now(), WireLen: len(b)})
			h.Flush()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestLiveFlowsCaptureAndShutdown(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := e.Run(ctx); err != nil {
			t.Error(err)
		}
	})
	alertsCh, unsubscribe := e.Subscribe()
	defer unsubscribe()
	web := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}
	pkt := func(port uint16) []byte { return tp.UDP(tp.Laptop, web, 50000+port, 9999, []byte("payload")) }
	src.ch <- pkt(1)
	src.ch <- tp.UDP(tp.Camera, web, 50005, 9999, nil)
	id := tp.Laptop.MAC.String()
	eventually(t, "device", func() bool { _, ok := e.Registry().Get(id); return ok })

	if _, err := e.StartCapture("02:02:02:02:02:02", time.Second); err == nil {
		t.Error("capture of an unknown device accepted")
	}
	if _, err := e.StartCapture(id, time.Hour); err == nil {
		t.Error("capture beyond pcap.max_duration accepted")
	}
	c, err := e.StartCapture(id, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	src.ch <- pkt(2)
	src.ch <- tp.UDP(tp.Camera, web, 50005, 9999, nil) // another device: must not be captured
	eventually(t, "captured packet", func() bool { s := e.Status(); return len(s.Capturing) == 1 && s.Capturing[0].Packets == 1 })
	if _, ok := e.CapturePath(c.ID); ok {
		t.Error("unfinished capture offered for download")
	}
	if !e.StopCapture(c.ID) {
		t.Error("capture not found")
	}
	path, ok := e.CapturePath(c.ID)
	r, err := capture.OpenPcap(path, "")
	if !ok || err != nil {
		t.Fatalf("path %q: %v", path, err)
	}
	defer r.Close()
	if err := r.Run(ctx, handlerFunc(func(f capture.Frame) {
		if !bytes.Equal(f.Data, pkt(2)) {
			t.Error("wrong packet in capture file")
		}
	})); err != nil || r.Stats().Received != 1 {
		t.Errorf("%d packets, %v", r.Stats().Received, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("capture file mode %v", fi.Mode())
	}
	select {
	case a := <-alertsCh:
		if a.Kind != "payload_capture" || a.ID == 0 {
			t.Errorf("alert %+v", a)
		}
	case <-time.After(5 * time.Second):
		t.Error("payload capture raised no alert")
	}
	if fl := e.LiveFlows(flows.Filter{Device: id}, 1); len(fl) != 1 || fl[0].ClientPort != 50002 {
		t.Errorf("live flows: %+v", fl)
	}
	cancel()
	wg.Wait()
	if fl, _ := e.Store().Flows(context.Background(), store.FlowQuery{}); len(fl) != 3 {
		t.Errorf("%d flows stored at shutdown, want 3", len(fl))
	}
}

type handlerFunc func(capture.Frame)

func (h handlerFunc) Frame(f capture.Frame) { h(f) }
func (h handlerFunc) Flush()                {}

func TestDispatcherDropsWhenWorkersAreBusy(t *testing.T) {
	e := newEngine(t, &feed{}, false, nil)
	w := &worker{in: make(chan *batch, 2)}
	d := &dispatcher{workers: []*worker{w}, cur: make([]*batch, 1), dropped: &e.stats.queueDrops}
	for range 5 {
		d.Frame(capture.Frame{Data: []byte("x")})
		d.Flush()
	}
	if got := e.stats.queueDrops.Load(); got != 3 || len(w.in) != 2 {
		t.Errorf("dropped %d, queued %d", got, len(w.in))
	}
}

func TestCaptureTimeLimitAndExpiry(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var full atomic.Bool
		cfg := config.Default().Pcap
		m := &captureManager{dir: dir, cfg: cfg, log: slog.New(slog.DiscardHandler), snaplen: full.Store}
		c, err := m.start("ip:2001:db8::1", 30*time.Second)
		if err != nil || !full.Load() {
			t.Fatalf("start: %v full=%v", err, full.Load())
		}
		time.Sleep(29 * time.Second)
		if len(m.running()) != 1 {
			t.Error("stopped early")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if len(m.running()) != 0 || full.Load() {
			t.Error("capture outlived its time limit")
		}
		if l := m.list(); len(l) != 1 || l[0].Device != c.Device || l[0].Active {
			t.Errorf("list %+v", l)
		}
		m.expire(time.Now().Add(6 * 24 * time.Hour))
		if len(m.list()) != 1 {
			t.Error("expired too early")
		}
		m.expire(time.Now().Add(8 * 24 * time.Hour))
		if len(m.list()) != 0 {
			t.Error("payload file kept past retention")
		}
		m.close()
	})
}

// A recording names one device. Neither side of a relay may leak into the
// other's, and it must survive the device's entry being replaced.
func TestCaptureBehindRelay(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = e.Run(ctx) })
	defer wg.Wait()
	defer cancel()
	web := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}
	src.ch <- tp.UDP(tp.Extender, tp.H("01:00:5e:00:00:fb", "224.0.0.251"), 5353, 5353, tp.DNS("", 0, tp.PTR("_mywifiext._tcp.local", "x._mywifiext._tcp.local")))
	src.ch <- tp.ARP(1, tp.TV, tp.Router.IP)
	extID := tp.Extender.MAC.String()
	tvID := extID + "@" + tp.TV.IP.String()
	eventually(t, "TV", func() bool { _, ok := e.Registry().Get(tvID); return ok })
	var ids []string
	for _, dev := range []string{extID, tvID} {
		c, err := e.StartCapture(dev, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	src.ch <- tp.UDP(tp.TV, web, 1, 9999, []byte("from TV"))
	src.ch <- tp.UDP(web, tp.TV, 9999, 1, []byte("to TV"))
	src.ch <- tp.UDP(tp.Extender, web, 2, 9999, []byte("extender"))
	src.ch <- tp.ARP(1, tp.TV, tp.Router.IP)
	// The server's answer reveals the TV's own MAC.
	bcast := tp.H("ff:ff:ff:ff:ff:ff", "255.255.255.255")
	src.ch <- tp.UDP(tp.H(extID, "0.0.0.0"), bcast, 68, 67, tp.DHCP(1, tp.TabletMAC, netip.Addr{}, map[uint8][]byte{53: {decode.DHCPRequest}, 50: tp.TV.IP.AsSlice()}))
	src.ch <- tp.UDP(tp.Router, bcast, 67, 68, tp.DHCP(2, tp.TabletMAC, tp.TV.IP, map[uint8][]byte{53: {decode.DHCPAck}}))
	eventually(t, "merge", func() bool { d, _ := e.Registry().Get(tvID); return d.ID == tp.TabletMAC.String() })
	src.ch <- tp.UDP(tp.TV, web, 1, 9999, []byte("TV again"))
	eventually(t, "packets", func() bool { return e.Status().Packets == 9 })
	for i, want := range []string{"extender", "|TV again|from TV|to TV"} {
		if !e.StopCapture(ids[i]) {
			t.Fatal("capture not found")
		}
		path, ok := e.CapturePath(ids[i])
		r, err := capture.OpenPcap(path, "")
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		var got []string
		_ = r.Run(ctx, handlerFunc(func(f capture.Frame) {
			var p decode.Packet
			_ = decode.Decode(f.Data, decode.LinkEthernet, &p)
			if p.DstPort != 67 { // sent with the extender's MAC and no address
				got = append(got, string(p.Payload))
			}
		}))
		r.Close()
		slices.Sort(got) // several workers write to one recording
		if s := strings.Join(got, "|"); s != want {
			t.Errorf("recording %d holds %q, want %q", i, s, want)
		}
	}
	for _, c := range e.Captures() {
		if c.Device != extID && c.Device != tvID {
			t.Errorf("recording listed under %q", c.Device)
		}
	}
}

func TestFlowContent(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = e.Run(ctx) })
	defer wg.Wait()
	defer cancel()
	web, router := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}, tp.Router
	post := []byte("POST /save HTTP/1.1\r\nHost: app\r\nContent-Length: 9\r\n\r\n{\"n\": 42}")
	sent := uint64(0)
	send := func(b []byte) { src.ch <- b; sent++ }
	say := func(server tp.Host, port uint16) {
		for _, f := range tp.Conn(tp.Laptop, server, port, 80, post, []byte("HTTP/1.1 204 No Content\r\n\r\n")) {
			send(f)
		}
	}
	find := func(port uint16) (id uint64) {
		eventually(t, "flow", func() bool {
			for _, f := range e.LiveFlows(flows.Filter{}, 100) {
				if f.ClientPort == port && f.PktsIn > 1 {
					id = f.ID
				}
			}
			return id != 0
		})
		return id
	}
	say(web, 40001) // before the recording
	send(tp.UDP(tp.Laptop, web, 40004, 9999, []byte("first")))
	before := find(40001)
	eventually(t, "devices", func() bool {
		return len(e.Registry().List()) > 1 || func() bool { send(tp.ARP(1, router, tp.Laptop.IP)); return false }()
	})
	eventually(t, "earlier packets", func() bool { return e.Status().Packets == sent }) // a recording gets what is still queued
	time.Sleep(5 * time.Millisecond)                                                    // more than the rounding of timestamps
	// Recording both ends must not show everything twice.
	var ids []string
	for _, dev := range []string{tp.Laptop.MAC.String(), router.MAC.String()} {
		c, err := e.StartCapture(dev, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	say(router, 40002)
	src.ch <- tp.UDP(tp.Laptop, web, 40004, 9999, []byte("second")) // the first was sent earlier
	for _, port := range []uint16{40003, 40003} {
		src.ch <- tp.UDP(tp.Laptop, router, port, 9999, []byte("ping"))
	}
	check := func(when string) {
		t.Helper()
		var c *FlowContent
		eventually(t, when, func() bool {
			var ok bool
			var err error
			c, ok, err = e.FlowContent(ctx, find(40002))
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			return len(c.Exchanges) == 1 && c.Exchanges[0].Response != nil && len(c.Recordings) == 2
		})
		if string(c.Exchanges[0].Request.Body) != `{"n": 42}` || len(c.Messages) != 2 || c.Unparsed || c.Midway {
			t.Errorf("%s: %+v", when, c.Conversation)
		}
	}
	check("while recording")
	for _, id := range ids {
		e.StopCapture(id)
	}
	check("after recording")
	if c, _, err := e.FlowContent(ctx, find(40002)); err != nil || c.Flow.ClientPort != 40002 {
		t.Errorf("flow %v %v", c, err)
	}
	if c, ok, err := e.FlowContent(ctx, before); err != nil || !ok || len(c.Messages) != 0 || len(c.Recordings) != 0 {
		t.Errorf("a flow from before the recording: %+v %v %v", c, ok, err)
	}
	if _, ok, err := e.FlowContent(ctx, 1); ok || err != nil {
		t.Errorf("unknown flow: %v %v", ok, err)
	}
	for _, f := range e.LiveFlows(flows.Filter{Transport: "udp"}, 10) {
		want, late := 2, f.ClientPort == 40004
		if late {
			want = 1
		}
		if c, _, err := e.FlowContent(ctx, f.ID); err != nil || len(c.Messages) != want || c.Midway != late {
			t.Errorf("datagrams: %+v %v", c, err)
		}
	}
}

func TestKeepPlaintext(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, func(o *Options) { o.Config.Plaintext.FlowBytes = 2048 })
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = e.Run(ctx) })
	stop := sync.OnceFunc(func() { cancel(); wg.Wait() })
	defer stop()
	web := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}
	sent := uint64(0)
	say := func(from tp.Host, port, server uint16, req, resp string) {
		for _, f := range tp.Conn(from, web, port, server, []byte(req), []byte(resp)) {
			src.ch <- f
			sent++
		}
	}
	const req = "POST /in HTTP/1.1\r\nHost: app\r\nCookie: sid=topsecret\r\nContent-Length: 28\r\n\r\npassword=hunter2&note=public"
	say(tp.Laptop, 40001, 80, req, "HTTP/1.1 204 No Content\r\n\r\n")
	say(tp.Camera, 40002, 80, req, "HTTP/1.1 204 No Content\r\n\r\n")
	id := tp.Laptop.MAC.String()
	eventually(t, "devices", func() bool { _, ok := e.Registry().Get(id); return ok })
	set := func(on bool) {
		t.Helper()
		// The setting applies to packets that are still queued, too.
		eventually(t, "earlier packets", func() bool { return e.Status().Packets == sent })
		if d, err := e.EditDevice(id, discovery.Meta{KeepContent: &on}); err != nil || d.KeepContent != on {
			t.Fatal(d, err)
		}
	}
	set(true)
	eventually(t, "full packets", func() bool { e.snaplen.mu.Lock(); defer e.snaplen.mu.Unlock(); return e.snaplen.full })
	say(tp.Laptop, 40003, 80, req, "HTTP/1.1 204 No Content\r\n\r\n")
	say(tp.Camera, 40004, 80, req, "HTTP/1.1 204 No Content\r\n\r\n")
	say(tp.Laptop, 40005, 443, "\x16\x03\x01\x00\x04\x01\x00\x00\x00", "secret")
	say(tp.Laptop, 40006, 7777, "private protocol", "private answer")
	say(tp.Laptop, 40007, 80, "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"+strings.Repeat("x", 1200))
	src.ch <- tp.TCP(web, tp.Laptop, 80, 40007, decode.ACK, 99999, 0, bytes.Repeat([]byte("y"), 1400))
	sent++
	flow := func(port uint16) (id uint64) {
		eventually(t, "flow", func() bool {
			for _, f := range e.LiveFlows(flows.Filter{}, 100) {
				if f.ClientPort == port {
					id = f.ID
				}
			}
			return id != 0
		})
		return id
	}
	get := func(port uint16) *FlowContent {
		c, ok, err := e.FlowContent(ctx, flow(port))
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return c
	}
	eventually(t, "content", func() bool { return get(40007).Truncated })
	c := get(40003)
	if !c.Kept || c.Midway || c.Truncated || len(c.Exchanges) != 1 || c.Exchanges[0].Response == nil || string(c.Exchanges[0].Request.Body) != "password=*******&note=public" {
		t.Errorf("kept flow: %+v", c.Conversation)
	}
	for _, port := range []uint16{40001, 40002, 40004, 40005, 40006} {
		if c := get(port); c.Kept || len(c.Messages) != 0 {
			t.Errorf("content of flow from port %d kept: %+v", port, c.Conversation)
		}
	}
	set(false)
	say(tp.Laptop, 40008, 80, req, "HTTP/1.1 204 No Content\r\n\r\n")
	flow(40008)
	stop()
	n := 0
	for _, f := range must(e.Store().Flows(context.Background(), store.FlowQuery{})) {
		if ps := must(e.Store().Content(context.Background(), f.ID)); len(ps) > 0 {
			n++
			if f.ClientPort != 40003 && f.ClientPort != 40007 {
				t.Errorf("content of flow from port %d stored", f.ClientPort)
			}
		}
	}
	if n != 2 {
		t.Errorf("content of %d flows stored", n)
	}
	if as := must(e.Store().Alerts(context.Background(), id, false, 100)); !slices.ContainsFunc(as, func(a alerts.Alert) bool { return a.Kind == "payload_capture" }) {
		t.Errorf("no alert in %+v", as)
	}
	files, _ := filepath.Glob(filepath.Join(e.Config().StateDir, "n.db*"))
	for _, f := range files {
		b := must(os.ReadFile(f))
		for _, s := range []string{"hunter2", "topsecret", "private"} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains %q", f, s)
			}
		}
	}
	for _, w := range e.workers {
		if len(w.kept) != 0 || w.waiting != 0 {
			t.Errorf("%d flows and %d bytes left behind", len(w.kept), w.waiting)
		}
	}
}

// A flow that is both recorded and kept is shown once, as recorded.
func TestRecordingPreferredOverKept(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, nil)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = e.Run(ctx) })
	defer wg.Wait()
	defer cancel()
	web := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}
	id := tp.Laptop.MAC.String()
	src.ch <- tp.ARP(1, tp.Laptop, tp.Router.IP)
	eventually(t, "device", func() bool { _, ok := e.Registry().Get(id); return ok })
	on := true
	if _, err := e.EditDevice(id, discovery.Meta{KeepContent: &on}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.StartCapture(id, time.Minute); err != nil {
		t.Fatal(err)
	}
	src.ch <- tp.UDP(tp.Laptop, web, 40001, 514, []byte("password=hunter2"))
	eventually(t, "both copies", func() bool {
		fl := e.LiveFlows(flows.Filter{Transport: "udp"}, 1)
		if len(fl) == 0 {
			return false
		}
		c, _, err := e.FlowContent(ctx, fl[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Messages) > 1 {
			t.Fatalf("shown twice: %+v", c.Messages)
		}
		return c.Kept && len(c.Recordings) == 1 && string(c.Messages[0].Data) == "password=hunter2"
	})
}

func TestLookups(t *testing.T) {
	respond := func(rcode, flags byte, b []byte) []byte {
		b[2], b[3] = 0x81|flags, 0x80|rcode
		return b
	}
	https := tp.RR{Name: "both.example", Type: 65, TTL: 1, Data: []byte{0, 1, 0}}
	run := func(t *testing.T, on bool) []store.NameLookups {
		src := &feed{make(chan []byte)}
		e := newEngine(t, src, false, func(o *Options) { o.Config.Enrich.DNSLookups = on })
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() { _ = e.Run(ctx) })
		port := uint16(50000)
		ask := func(name string, typ uint16, answer []byte) {
			port++
			src.ch <- tp.UDP(tp.Laptop, tp.Router, port, 53, tp.DNS(name, typ))
			src.ch <- tp.UDP(tp.Router, tp.Laptop, 53, port, answer)
		}
		for range 3 {
			ask("both.example", decode.TypeA, tp.DNS("both.example", decode.TypeA, tp.CNAME("both.example", "x.example", 1), tp.A("x.example", "192.0.2.1", 1), tp.A("x.example", "192.0.2.2", 1)))
			ask("both.example", decode.TypeAAAA, respond(0, 0, tp.DNS("both.example", decode.TypeAAAA)))
			ask("both.example", 65, tp.DNS("both.example", 65, https))
		}
		ask("ads.example", decode.TypeA, tp.DNS("ads.example", decode.TypeA, tp.A("ads.example", "0.0.0.0", 1)))
		ask("ads.example", decode.TypeAAAA, tp.DNS("ads.example", decode.TypeAAAA, tp.A("ads.example", "::", 1)))
		ask("gone.example", decode.TypeA, respond(3, 0, tp.DNS("gone.example", decode.TypeA)))
		ask("refused.example", decode.TypeA, respond(5, 0, tp.DNS("refused.example", decode.TypeA)))
		ask("v4only.example", decode.TypeAAAA, respond(0, 0, tp.DNS("v4only.example", decode.TypeAAAA)))
		ask("1.2.0.192.in-addr.arpa", decode.TypePTR, tp.DNS("1.2.0.192.in-addr.arpa", decode.TypePTR, tp.PTR("1.2.0.192.in-addr.arpa", "host.example")))
		ask("large.example", decode.TypeA, respond(0, 2, tp.DNS("large.example", decode.TypeA))) // asked again over TCP
		src.ch <- tp.UDP(tp.Router, tp.Laptop, 53, 60000, tp.DNS("forged.example", decode.TypeA, tp.A("forged.example", "192.0.2.9", 1)))
		cancel()
		wg.Wait()
		return must2(e.Store().Lookups(context.Background(), tp.Laptop.MAC.String(), store.LookupQuery{}))
	}
	got := map[string]string{}
	for _, l := range run(t, true) {
		got[l.Name] = fmt.Sprint(l.Types, l.Outcome, l.Answers, l.Times)
	}
	want := map[string]string{
		"both.example": "[1 28 65] ok [192.0.2.1 192.0.2.2] 3", "ads.example": "[1 28] blocked [0.0.0.0 ::] 1", "gone.example": "[1] missing [] 1",
		"refused.example": "[1] failed [] 1", "v4only.example": "[28] empty [] 1", "1.2.0.192.in-addr.arpa": "[12] ok [host.example] 1",
	}
	for name := range want {
		if got[name] != want[name] {
			t.Errorf("%s: %s, want %s", name, got[name], want[name])
		}
		delete(got, name)
	}
	if len(got) > 0 {
		t.Errorf("unexpected lookups %v", got)
	}
	if l := run(t, false); len(l) != 0 {
		t.Errorf("stored although it is off: %+v", l)
	}
}

func must2[T any](v T, _ int, err error) T { return must(v, err) }

func TestClear(t *testing.T) {
	src := &feed{make(chan []byte)}
	e := newEngine(t, src, false, func(o *Options) {
		if err := o.Store.PutSetting(t.Context(), startedKey, time.Now().AddDate(-1, 0, 0)); err != nil {
			t.Fatal(err)
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = e.Run(ctx) })
	stop := sync.OnceFunc(func() { cancel(); wg.Wait() })
	defer stop()
	web := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}
	st, id := e.Store(), tp.Laptop.MAC.String()
	if err := e.SetRules(ctx, alerts.Rules{Disabled: []string{"new_asn"}, CooldownSec: 7, UploadMinBytes: 1, UploadFactor: 2}); err != nil {
		t.Fatal(err)
	}
	src.ch <- tp.UDP(tp.Laptop, web, 40001, 514, []byte("one"))
	src.ch <- tp.UDP(tp.Camera, web, 40002, 514, []byte("two"))
	eventually(t, "stored devices and alerts", func() bool {
		return len(must(st.Devices(ctx))) == 2 && len(must(st.Alerts(ctx, "", false, 10))) == 2
	})
	if _, err := e.EditDevice(id, discovery.Meta{Label: new("mine"), KeepContent: new(true)}); err != nil {
		t.Fatal(err)
	}
	if err := e.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	if d, a := must(st.Devices(ctx)), must(st.Alerts(ctx, "", false, 10)); len(d)+len(a) != 0 {
		t.Errorf("left in the database: %+v %+v", d, a)
	}
	if s := e.Status(); s.Devices != 0 || s.Flows != 0 || len(s.Plaintext.Devices) != 0 {
		t.Errorf("left in memory: %+v", s)
	}
	// What is still there comes back at once, without its past and without alerts.
	src.ch <- tp.UDP(tp.Laptop, web, 40001, 514, []byte("three"))
	eventually(t, "device", func() bool { return len(must(st.Devices(ctx))) > 0 })
	if d, ok := e.Registry().Get(id); !ok || d.Label != "" || d.KeepContent {
		t.Errorf("device after clearing: %+v", d)
	}
	stop()
	bg := context.Background()
	if fl := must(st.Flows(bg, store.FlowQuery{})); len(fl) != 1 || fl[0].PktsOut != 1 {
		t.Errorf("flows after clearing: %+v", fl)
	}
	if a := must(st.Alerts(bg, "", false, 10)); len(a) != 0 {
		t.Errorf("alerts after clearing: %+v", a)
	}
	var started time.Time
	if ok, err := st.Setting(bg, startedKey, &started); !ok || err != nil || time.Since(started) > time.Minute {
		t.Errorf("start %v %v %v", started, ok, err)
	}
	var rules alerts.Rules
	if ok, err := st.Setting(bg, rulesKey, &rules); !ok || err != nil || rules.CooldownSec != 7 {
		t.Errorf("rules %+v %v %v", rules, ok, err)
	}
	if err := e.Clear(bg); err != nil || len(must(st.Devices(bg)))+e.Status().Devices != 0 { // as after reading a file
		t.Errorf("clearing after the run: %v", err)
	}
}

// Results that were on their way when everything was cleared must not come back.
func TestClearDropsOlderMessages(t *testing.T) {
	e := newEngine(t, &feed{}, false, nil)
	old := message{epoch: e.epoch.Load(), now: time.Now(), sightings: []discovery.Sighting{{Time: time.Now(), Source: "arp", MAC: tp.Laptop.MAC, IP: tp.Laptop.IP}}}
	e.forget()
	if e.handle(&old); len(e.registry.List()) != 0 {
		t.Error("an old message was used")
	}
	old.epoch = e.epoch.Load()
	if e.handle(&old); len(e.registry.List()) != 1 {
		t.Error("a new message was dropped")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func BenchmarkPipeline(b *testing.B) {
	c := config.Default()
	c.StateDir = b.TempDir()
	st, err := store.Open(b.Context(), filepath.Join(c.StateDir, "n.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	e, err := New(b.Context(), Options{Config: &c, Source: &feed{}, Store: st, Nets: discovery.NewNets(nil, nil), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		b.Fatal(err)
	}
	w := e.workers[0]
	frames := make([]*batch, 40)
	for i := range frames {
		frames[i] = &batch{}
		for j := range 256 {
			f := tp.TCP(tp.Laptop, tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr("93.184.216.34")}, uint16(i*256+j), 443, decode.ACK, 0, 0, make([]byte, 1400))
			frames[i].pkts = append(frames[i].pkts, meta{len(frames[i].buf), len(f), len(f), time.Now(), 0})
			frames[i].buf = append(frames[i].buf, f...)
		}
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() { // one packet per iteration, through decode, flows and inspection
		bt := frames[i/256%len(frames)]
		m := bt.pkts[i%256]
		w.packet(bt.buf[m.off:m.off+m.n], m)
		if i++; i%256 == 0 {
			w.msg = message{}
		}
	}
}

func TestCountryLearningRestartsWithNewSource(t *testing.T) {
	g, err := enrich.OpenGeoIP("", "")
	if err != nil {
		t.Fatal(err)
	}
	since := time.Unix(1700000000, 0)
	for _, tt := range []struct {
		stored string
		keep   bool
	}{{"built-in", true}, {"", false}, {"/old.mmdb", false}} {
		src := &feed{}
		e := newEngine(t, src, true, func(o *Options) {
			o.GeoIP = g
			if err := o.Store.PutSetting(t.Context(), countriesKey, countryData{tt.stored, since}); err != nil {
				t.Fatal(err)
			}
		})
		if got := e.rules.CountriesSince(); got.Equal(since) != tt.keep || !tt.keep && !got.IsZero() {
			t.Errorf("stored source %q: since %v", tt.stored, got)
		}
	}
}
