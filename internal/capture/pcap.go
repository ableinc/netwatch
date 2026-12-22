package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/bpf"

	"github.com/ableinc/netwatch/internal/decode"
)

const (
	pcapMicro = 0xa1b2c3d4
	pcapNano  = 0xa1b23c4d
	maxFrame  = 256 << 10
)

// PcapReader reads classic pcap files. It implements Source.
type PcapReader struct {
	r      *bufio.Reader
	c      io.Closer
	order  binary.ByteOrder
	nano   bool
	link   decode.LinkType
	vm     *bpf.VM
	count  atomic.Uint64
	closed atomic.Bool
}

// OpenPcap opens a pcap file, optionally applying a filter expression.
func OpenPcap(path, filter string) (*PcapReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	p, err := NewPcapReader(f, filter)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.c = f
	return p, nil
}

// NewPcapReader reads a pcap stream from r.
func NewPcapReader(r io.Reader, filter string) (*PcapReader, error) {
	p := &PcapReader{r: bufio.NewReaderSize(r, 1<<16)}
	var h [24]byte
	if _, err := io.ReadFull(p.r, h[:]); err != nil {
		return nil, fmt.Errorf("reading pcap header: %w", err)
	}
	for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		if m := o.Uint32(h[:]); m == pcapMicro || m == pcapNano {
			p.order, p.nano = o, m == pcapNano
		}
	}
	if p.order == nil {
		return nil, errors.New("not a classic pcap file (convert pcapng with: editcap -F pcap)")
	}
	switch lt := p.order.Uint32(h[20:]) & 0xffff; lt {
	case 1:
		p.link = decode.LinkEthernet
	case 12, 101:
		p.link = decode.LinkRaw
	default:
		return nil, fmt.Errorf("unsupported link type %d", lt)
	}
	if filter != "" {
		prog, err := CompileFilter(filter, p.link, maxFrame)
		if err != nil {
			return nil, err
		}
		if p.vm, err = bpf.NewVM(prog); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *PcapReader) LinkType() decode.LinkType { return p.link }
func (p *PcapReader) Stats() Stats              { return Stats{Received: p.count.Load()} }

// Close releases the underlying file.
func (p *PcapReader) Close() error {
	if p.c == nil || p.closed.Swap(true) {
		return nil
	}
	return p.c.Close()
}

// Run implements Source.
func (p *PcapReader) Run(ctx context.Context, h Handler) error {
	defer h.Flush()
	var hdr [16]byte
	var buf []byte
	for ctx.Err() == nil {
		if _, err := io.ReadFull(p.r, hdr[:]); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("reading pcap record: %w", err)
		}
		n := int(p.order.Uint32(hdr[8:]))
		if n > maxFrame {
			return fmt.Errorf("pcap record of %d bytes is too large", n)
		}
		if cap(buf) < n {
			buf = make([]byte, max(n, 2048))
		}
		buf = buf[:n]
		if _, err := io.ReadFull(p.r, buf); err != nil {
			return fmt.Errorf("reading pcap record: %w", err)
		}
		if p.vm != nil {
			if keep, err := p.vm.Run(buf); err != nil || keep == 0 {
				continue
			}
		}
		frac := int64(p.order.Uint32(hdr[4:]))
		if !p.nano {
			frac *= 1000
		}
		p.count.Add(1)
		h.Frame(Frame{Data: buf, Time: time.Unix(int64(p.order.Uint32(hdr[:])), frac), WireLen: max(n, int(p.order.Uint32(hdr[12:])))})
	}
	return nil
}

// PcapWriter writes a classic microsecond pcap stream.
type PcapWriter struct{ w io.Writer }

// NewPcapWriter writes the file header and returns a writer.
func NewPcapWriter(w io.Writer, link decode.LinkType) (*PcapWriter, error) {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, pcapMicro)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], maxFrame)
	lt := uint32(1)
	if link == decode.LinkRaw {
		lt = 101
	}
	binary.LittleEndian.PutUint32(h[20:], lt)
	_, err := w.Write(h)
	return &PcapWriter{w}, err
}

// Write appends one frame.
func (p *PcapWriter) Write(ts time.Time, wireLen int, data []byte) error {
	var h [16]byte
	binary.LittleEndian.PutUint32(h[:], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(h[4:], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(h[8:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[12:], uint32(max(wireLen, len(data))))
	if _, err := p.w.Write(h[:]); err != nil {
		return err
	}
	_, err := p.w.Write(data)
	return err
}
