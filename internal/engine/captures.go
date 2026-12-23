package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/decode"
)

const (
	fullSnaplen       = 262144
	maxActiveCaptures = 4
)

// Errors returned when starting a payload capture.
var (
	ErrPcapDisabled = errors.New("payload capture is disabled (pcap.enabled)")
	ErrPcapBusy     = errors.New("too many payload captures are running")
	ErrPcapEnded    = errors.New("traffic capture has ended")
	ErrPcapDuration = errors.New("invalid capture duration")
)

// Capture describes a payload capture.
type Capture struct {
	ID      string    `json:"id"`
	Device  string    `json:"device"`
	File    string    `json:"file"`
	Started time.Time `json:"started"`
	Until   time.Time `json:"until,omitzero"`
	Active  bool      `json:"active"`
	Bytes   int64     `json:"bytes"`
	Packets uint64    `json:"packets,omitzero"`
	Dropped uint64    `json:"dropped,omitzero"`
}

type pcapFrame struct {
	time time.Time
	wire int
	data []byte
}

type running struct {
	info    Capture
	ip      netip.Addr // for devices known by address only
	belongs func(device string, p *decode.Packet) bool
	ch      chan pcapFrame
	cancel  context.CancelFunc
	done    chan struct{}
	bytes   atomic.Int64
	packets atomic.Uint64
	dropped atomic.Uint64
}

// offer queues a copy of the frame if it belongs to the captured device.
func (r *running) offer(p *decode.Packet, data []byte) {
	if r.ip.IsValid() {
		if p.Src != r.ip && p.Dst != r.ip {
			return
		}
	} else if !r.belongs(r.info.Device, p) {
		return
	}
	select {
	case r.ch <- pcapFrame{p.Time, p.WireLen, slices.Clone(data)}:
	default:
		r.dropped.Add(1)
	}
}

func (r *running) snapshot() Capture {
	c := r.info
	c.Bytes, c.Packets, c.Dropped = r.bytes.Load(), r.packets.Load(), r.dropped.Load()
	return c
}

// captureManager runs opt-in, time-limited payload captures.
type captureManager struct {
	dir     string
	cfg     config.Pcap
	link    decode.LinkType
	snaplen func(full bool)
	log     *slog.Logger
	belongs func(device string, p *decode.Packet) bool

	active atomic.Pointer[[]*running]
	mu     sync.Mutex
	wg     sync.WaitGroup
	closed bool
}

var captureName = regexp.MustCompile(`^(\d{8}T\d{6}\.\d{3})_([0-9a-z.@-]+)\.pcap$`)

func (m *captureManager) running() []*running {
	if p := m.active.Load(); p != nil {
		return *p
	}
	return nil
}

func (m *captureManager) start(device string, d time.Duration) (Capture, error) {
	if !m.cfg.Enabled {
		return Capture{}, ErrPcapDisabled
	}
	if d < time.Second || d > m.cfg.MaxDuration {
		return Capture{}, fmt.Errorf("%w: must be between 1s and %s", ErrPcapDuration, m.cfg.MaxDuration)
	}
	r := &running{belongs: m.belongs, ch: make(chan pcapFrame, 1024), done: make(chan struct{})}
	if ip, ok := strings.CutPrefix(device, "ip:"); ok {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return Capture{}, err
		}
		r.ip = a
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.running()
	if m.closed {
		return Capture{}, ErrPcapEnded
	}
	if len(cur) >= maxActiveCaptures {
		return Capture{}, ErrPcapBusy
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return Capture{}, err
	}
	now := time.Now()
	id := now.UTC().Format("20060102T150405.000") + "_" + strings.ReplaceAll(device, ":", "-")
	path := filepath.Join(m.dir, id+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return Capture{}, err
	}
	r.info = Capture{ID: id, Device: device, File: path, Started: now, Until: now.Add(d), Active: true}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	r.cancel = cancel
	if len(cur) == 0 {
		m.snaplen(true)
	}
	next := append(slices.Clone(cur), r)
	m.active.Store(&next)
	m.wg.Go(func() {
		defer close(r.done)
		err := m.write(ctx, r, f)
		cancel()
		m.finish(r)
		if err := errors.Join(err, f.Close()); err != nil {
			m.log.Error("payload capture failed", "file", path, "err", err)
		}
	})
	return r.snapshot(), nil
}

func (m *captureManager) write(ctx context.Context, r *running, f *os.File) error {
	bw := bufio.NewWriter(f)
	w, err := capture.NewPcapWriter(bw, m.link)
	if err != nil {
		return err
	}
	put := func(p pcapFrame) error {
		r.packets.Add(1)
		r.bytes.Add(int64(len(p.data)) + 16)
		return w.Write(p.time, p.wire, p.data)
	}
	flush := time.NewTicker(time.Second) // so that content can be shown while recording
	defer flush.Stop()
	for r.bytes.Load() < m.cfg.MaxBytes {
		select {
		case <-flush.C:
			if err := bw.Flush(); err != nil {
				return err
			}
		case p := <-r.ch:
			if err := put(p); err != nil {
				return err
			}
		case <-ctx.Done():
			for { // keep what was already queued
				select {
				case p := <-r.ch:
					if err := put(p); err != nil {
						return err
					}
				default:
					return bw.Flush()
				}
			}
		}
	}
	return bw.Flush()
}

func (m *captureManager) finish(r *running) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(m.running()), func(x *running) bool { return x == r })
	if len(next) > 0 {
		m.active.Store(&next)
		return
	}
	m.active.Store(nil)
	m.snaplen(false)
}

// stop ends a running capture early and waits for its file to be complete.
func (m *captureManager) stop(id string) bool {
	for _, r := range m.running() {
		if r.info.ID == id {
			r.cancel()
			<-r.done
			return true
		}
	}
	return false
}

func (m *captureManager) close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	for _, r := range m.running() {
		r.cancel()
	}
	m.wg.Wait()
}

// list returns running and finished captures, newest first.
func (m *captureManager) list() []Capture {
	out := []Capture{}
	for _, r := range m.running() {
		out = append(out, r.snapshot())
	}
	entries, _ := os.ReadDir(m.dir)
	for _, e := range entries {
		c, ok := m.stored(e)
		if ok && !slices.ContainsFunc(out, func(x Capture) bool { return x.ID == c.ID }) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Capture) int { return strings.Compare(b.ID, a.ID) })
	return out
}

func (m *captureManager) stored(e fs.DirEntry) (Capture, bool) {
	match := captureName.FindStringSubmatch(e.Name())
	if match == nil || !e.Type().IsRegular() {
		return Capture{}, false
	}
	info, err := e.Info()
	started, terr := time.Parse("20060102T150405.000", match[1])
	if err != nil || terr != nil {
		return Capture{}, false
	}
	dev := match[2]
	if a, ok := strings.CutPrefix(dev, "ip-"); ok {
		dev = "ip:" + a
		if !strings.Contains(a, ".") {
			dev = "ip:" + strings.ReplaceAll(a, "-", ":")
		}
	} else {
		dev = strings.ReplaceAll(dev, "-", ":")
	}
	return Capture{ID: strings.TrimSuffix(e.Name(), ".pcap"), Device: dev, File: filepath.Join(m.dir, e.Name()), Started: started, Bytes: info.Size()}, true
}

// path returns the file of a finished capture.
func (m *captureManager) path(id string) (string, bool) {
	for _, c := range m.list() {
		if c.ID == id && !c.Active {
			return c.File, true
		}
	}
	return "", false
}

// expire deletes payload files past their retention.
func (m *captureManager) expire(now time.Time) {
	for _, c := range m.list() {
		if !c.Active && now.Sub(c.Started) > time.Duration(m.cfg.KeepDays)*24*time.Hour {
			if err := os.Remove(c.File); err != nil {
				m.log.Warn("deleting expired payload capture", "err", err)
			}
		}
	}
}
