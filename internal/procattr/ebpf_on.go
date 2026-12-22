//go:build ebpf

package procattr

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/decode"
)

// The program copies this record to the ring buffer: pid_tgid (8 bytes), comm
// (16) and bytes 8 to 72 of the sock:inet_sock_set_state tracepoint.
const (
	evSize   = 8 + 16 + 64
	evTP     = 24
	tcpEstab = 1
	tcpSynSn = 2
)

// StartEBPF attributes TCP connections from a kernel tracepoint, which also
// catches connections too short for polling. The program is assembled in Go, so
// neither clang nor kernel headers are needed. Failure only logs a warning.
func (a *Attributor) StartEBPF(ctx context.Context, log *slog.Logger) {
	rd, cleanup, err := loadEBPF()
	if err != nil {
		log.Warn("eBPF attribution unavailable, polling only (needs CAP_BPF and CAP_PERFMON)", "err", err)
		return
	}
	stop := context.AfterFunc(ctx, func() { rd.Close() })
	go func() {
		defer stop()
		defer cleanup()
		// The connecting process is current at SYN_SENT, but the source port is
		// only final at ESTABLISHED, which runs in interrupt context.
		pending := map[uint64]proc{}
		for {
			rec, err := rd.Read()
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if err == nil {
				a.event(rec.RawSample, pending)
			}
		}
	}()
}

func (a *Attributor) event(b []byte, pending map[uint64]proc) {
	if len(b) < evSize {
		return
	}
	ne, tp := binary.NativeEndian, b[evTP:]
	sk := ne.Uint64(tp)
	switch ne.Uint32(tp[12:]) {
	case tcpSynSn:
		if len(pending) > 4096 {
			clear(pending)
		}
		comm := b[8:24]
		for i, c := range comm {
			if c == 0 {
				comm = comm[:i]
				break
			}
		}
		pending[sk] = proc{int(ne.Uint64(b) >> 32), decode.CleanText(comm, 32)}
	case tcpEstab:
		p, ok := pending[sk]
		if !ok {
			return
		}
		delete(pending, sk)
		sport, dport := ne.Uint16(tp[16:]), ne.Uint16(tp[18:]) // host byte order
		src, dst := netip.AddrFrom4([4]byte(tp[24:28])), netip.AddrFrom4([4]byte(tp[28:32]))
		if ne.Uint16(tp[20:]) == unix.AF_INET6 {
			src, dst = netip.AddrFrom16([16]byte(tp[32:48])).Unmap(), netip.AddrFrom16([16]byte(tp[48:64])).Unmap()
		}
		c := conn{decode.ProtoTCP, netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)}
		a.mu.Lock()
		if s, ok := a.sockets[c]; (!ok || s.pid == 0) && len(a.sockets) < maxSockets {
			s.proc, s.seen = p, time.Now()
			a.sockets[c] = s
		}
		a.mu.Unlock()
	}
}

func loadEBPF() (_ *ringbuf.Reader, cleanup func(), err error) {
	events, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 1 << 18})
	if err != nil {
		return nil, nil, err
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.TracePoint, License: "GPL", Instructions: program(events.FD())})
	if err != nil {
		events.Close()
		return nil, nil, err
	}
	tp, err := link.Tracepoint("sock", "inet_sock_set_state", prog, nil)
	if err != nil {
		prog.Close()
		events.Close()
		return nil, nil, err
	}
	closeAll := func() { tp.Close(); prog.Close(); events.Close() }
	rd, err := ringbuf.NewReader(events)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	return rd, closeAll, nil
}

func program(eventsFD int) asm.Instructions {
	const base = -evSize // record on the stack
	ins := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R2, asm.R6, 20, asm.Word), // newstate
		asm.JEq.Imm(asm.R2, tcpSynSn, "send"),
		asm.JNE.Imm(asm.R2, tcpEstab, "exit"),
		asm.FnGetCurrentPidTgid.Call().WithSymbol("send"),
		asm.StoreMem(asm.RFP, base, asm.R0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, base+8),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),
	}
	for off := int16(0); off < 64; off += 8 {
		ins = append(ins, asm.LoadMem(asm.R1, asm.R6, 8+off, asm.DWord), asm.StoreMem(asm.RFP, base+evTP+off, asm.R1, asm.DWord))
	}
	return append(ins,
		asm.LoadMapPtr(asm.R1, eventsFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, base),
		asm.Mov.Imm(asm.R3, evSize),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnRingbufOutput.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
}
