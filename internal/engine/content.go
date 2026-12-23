package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/content"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/flows"
)

const (
	contentTimeout = 20 * time.Second // for reading the recordings of one flow
	// Collected before reassembly, which drops duplicates.
	maxFlowBytes   = 4 * content.MaxBytes
	maxFlowPackets = 50000
)

// FlowContent is what recordings hold of a flow.
type FlowContent struct {
	Flow flows.Record `json:"flow"`
	*content.Conversation
	Recordings []string `json:"recordings"` // ids of those with packets of the flow
	Kept       bool     `json:"kept"`       // some of it was kept because that is on for a device
}

// Flow finds a tracked or stored flow.
func (e *Engine) Flow(ctx context.Context, id uint64) (flows.Record, bool, error) {
	for _, w := range e.workers {
		var f flows.Flow
		found := false
		w.mu.Lock()
		w.table.Each(func(x *flows.Flow) bool {
			if found = x.ID == id; found {
				f = *x
			}
			return !found
		})
		w.mu.Unlock()
		if found {
			return e.enrich(&f, true), true, nil
		}
	}
	return e.opts.Store.Flow(ctx, id)
}

// FlowContent rebuilds the content of a flow from payload recordings, from what
// was kept of it, and from the file being replayed if there is one.
func (e *Engine) FlowContent(ctx context.Context, id uint64) (*FlowContent, bool, error) {
	f, ok, err := e.Flow(ctx, id)
	if err != nil || !ok {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, contentTimeout)
	defer cancel()
	select {
	case e.reading <- struct{}{}:
		defer func() { <-e.reading }()
	case <-ctx.Done():
		return nil, true, ctx.Err()
	}
	c := &collector{flow: &f, from: f.Start.Add(-time.Millisecond), to: f.Last.Add(2 * time.Millisecond)} // files and database round down
	out := &FlowContent{Flow: f, Recordings: []string{}}
	for _, r := range e.captures.list() {
		end := time.Now()
		if !r.Active {
			fi, err := os.Stat(r.File)
			if err != nil {
				continue // expired just now
			}
			end = fi.ModTime()
		}
		if r.Started.After(f.Last.Add(time.Second)) || end.Before(f.Start.Add(-time.Second)) {
			continue
		}
		had := len(c.packets)
		if err := c.read(ctx, r.File); err != nil {
			e.log.Warn("reading a payload recording", "file", r.File, "err", err)
		}
		if len(c.packets) > had {
			out.Recordings = append(out.Recordings, r.ID)
		}
	}
	keptAll := true
	if !e.opts.Replay {
		ps, err := e.opts.Store.Content(ctx, id)
		if err != nil {
			return nil, true, err
		}
		for _, p := range ps { // after the recordings, which are preferred
			c.packets = append(c.packets, collected{Packet: p.Packet})
			keptAll = keptAll && !p.Last
		}
		out.Kept = len(ps) > 0
	}
	if e.opts.ReplayFile != "" {
		if err := c.read(ctx, e.opts.ReplayFile); err != nil {
			e.log.Warn("reading the replayed file", "err", err)
		}
	}
	if err := ctx.Err(); err != nil && len(c.packets) == 0 {
		return nil, true, err
	}
	out.Conversation = content.Assemble(c.sorted())
	if len(c.packets) > 0 && c.packets[0].Time.After(f.Start.Add(2*time.Millisecond)) {
		out.Midway = true
	}
	out.Truncated = out.Truncated || c.full || !keptAll && len(out.Recordings) == 0 || ctx.Err() != nil
	return out, true, nil
}

// collector picks the packets of one flow out of capture files.
type collector struct {
	flow     *flows.Record
	from, to time.Time
	packets  []collected
	size     int
	full     bool

	file int
	link decode.LinkType
	stop context.CancelFunc
	pkt  decode.Packet
}

type collected struct {
	content.Packet
	file int // 0: not from a file but kept, with secrets masked
}

func (c *collector) read(ctx context.Context, path string) error {
	src, err := capture.OpenPcap(path, "")
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil // expired, or started just now
	}
	if err != nil {
		return err
	}
	defer src.Close()
	ctx, c.stop = context.WithCancel(ctx)
	defer c.stop()
	c.file++
	c.link = src.LinkType()
	if err = src.Run(ctx, c); errors.Is(err, io.ErrUnexpectedEOF) {
		return nil // still being written
	}
	return err
}

// Frame implements capture.Handler.
func (c *collector) Frame(f capture.Frame) {
	if f.Time.Before(c.from) || f.Time.After(c.to) || c.full {
		return
	}
	p := &c.pkt
	p.Time, p.WireLen, p.VLAN = f.Time, f.WireLen, 0
	if decode.Decode(f.Data, c.link, p) != nil || !p.IsIP() || p.Fragment || flows.ProtoName(p.Proto) != c.flow.Transport {
		return
	}
	src, dst := netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort)
	client, server := netip.AddrPortFrom(c.flow.Client, c.flow.ClientPort), netip.AddrPortFrom(c.flow.Server, c.flow.ServerPort)
	out := src == client && dst == server
	if !out && (src != server || dst != client) {
		return
	}
	if c.size += len(p.Payload); c.size > maxFlowBytes || len(c.packets) >= maxFlowPackets {
		c.full = true
		c.stop()
		return
	}
	c.packets = append(c.packets, collected{content.Packet{Time: p.Time, FromClient: out, TCP: p.Proto == decode.ProtoTCP, SYN: p.TCPFlags&decode.SYN != 0,
		Seq: p.Seq, Data: slices.Clone(p.Payload), Len: max(p.PayloadLen, len(p.Payload))}, c.file})
}

// Flush implements capture.Handler.
func (c *collector) Flush() {}

// sorted returns the packets by time. Both ends of a flow may have been
// recorded, each into its own file, and it may have been kept as well.
func (c *collector) sorted() []content.Packet {
	slices.SortStableFunc(c.packets, func(a, b collected) int { return a.Time.Compare(b.Time) })
	var out []content.Packet
	for i, p := range c.packets {
		dup := false
		for j := i - 1; j >= 0 && !dup && c.packets[j].Time.Equal(p.Time); j-- {
			q := c.packets[j]
			dup = q.file != p.file && q.FromClient == p.FromClient && q.Seq == p.Seq && q.Len == p.Len && (p.file == 0 || bytes.Equal(q.Data, p.Data))
		}
		if !dup {
			out = append(out, p.Packet)
		}
	}
	return out
}
