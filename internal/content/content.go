// Package content rebuilds what was said in one flow from its recorded packets.
// Everything it reads is chosen by whoever sent the packets.
package content

import (
	"slices"
	"time"
)

// Limits on what is kept of one flow.
const (
	MaxBytes    = 1 << 20
	maxMessages = 2000
	maxHeld     = 1000        // out-of-order segments waiting for a gap to fill
	maxWait     = time.Second // how long they wait
)

// Packet is one recorded packet of the flow.
type Packet struct {
	Time       time.Time
	FromClient bool
	TCP, SYN   bool
	Seq        uint32
	Data       []byte // recorded payload; it is not modified
	Len        int    // payload length on the wire, at least len(Data)
}

// Message is what one side sent without the other side saying anything in
// between, or one datagram.
type Message struct {
	Time    time.Time `json:"time"`
	From    string    `json:"from"` // client or server
	Data    []byte    `json:"data"`
	Missing int       `json:"missing,omitzero"` // bytes before Data that were not recorded
	Cut     int       `json:"cut,omitzero"`     // bytes of the datagram after Data that were not recorded
}

// Conversation is the content of a flow.
type Conversation struct {
	Messages  []Message  `json:"messages"`
	Exchanges []Exchange `json:"http,omitempty"`
	Unparsed  bool       `json:"unparsed"`  // Messages has data that is not in Exchanges
	Midway    bool       `json:"midway"`    // the flow started before the recording
	Truncated bool       `json:"truncated"` // there is more than MaxBytes
}

type side struct {
	name    string
	started bool
	next    uint32 // next expected sequence number
	cut     int    // bytes missing since the last message
	held    []Packet
}

type assembler struct {
	Conversation
	size           int
	client, server side
}

// Assemble puts packets, which must be in order of time, together.
func Assemble(packets []Packet) *Conversation {
	a := &assembler{client: side{name: "client"}, server: side{name: "server"}}
	a.Messages = []Message{}
	for _, p := range packets {
		for _, s := range []*side{&a.client, &a.server} {
			if len(s.held) > 0 && p.Time.Sub(s.held[0].Time) > maxWait {
				a.release(s)
			}
		}
		s := &a.server
		if p.FromClient {
			s = &a.client
		}
		if p.TCP {
			a.tcp(s, p)
		} else if p.Len > 0 {
			a.emit(s, p, true)
		}
	}
	a.release(&a.client)
	a.release(&a.server)
	a.Exchanges, a.Unparsed = parseHTTP(a.Messages)
	return &a.Conversation
}

func (a *assembler) tcp(s *side, p Packet) {
	if p.SYN {
		p.Seq++
		if !s.started {
			s.started, s.next = true, p.Seq
		}
	}
	if p.Len == 0 {
		return
	}
	if !s.started {
		s.started, s.next, a.Midway = true, p.Seq, true
	}
	if int32(p.Seq-s.next) > 0 {
		if s.held = append(s.held, p); len(s.held) > maxHeld {
			a.release(s)
		}
		return
	}
	a.segment(s, p)
	// The gap may be filled now.
	for again := len(s.held) > 0; again; {
		again = false
		for i, h := range s.held {
			if int32(h.Seq-s.next) <= 0 {
				s.held = slices.Delete(s.held, i, i+1)
				a.segment(s, h)
				again = len(s.held) > 0
				break
			}
		}
	}
}

// segment appends what is new in p, which starts at or before the expected
// sequence number.
func (a *assembler) segment(s *side, p Packet) {
	old := int(int32(s.next - p.Seq))
	if old < 0 || old >= p.Len {
		return // retransmission
	}
	lost := p.Len - max(len(p.Data), old) // cut off by the recorder
	p.Data = p.Data[min(old, len(p.Data)):]
	s.next = p.Seq + uint32(p.Len)
	if len(p.Data) > 0 {
		a.emit(s, p, false)
	}
	s.cut += lost
}

// release gives up on filling gaps.
func (a *assembler) release(s *side) {
	held := s.held
	s.held = nil
	slices.SortStableFunc(held, func(x, y Packet) int { return int(int32(x.Seq - y.Seq)) })
	for _, p := range held {
		if gap := int32(p.Seq - s.next); gap > 0 {
			s.cut += int(gap)
			s.next = p.Seq
		}
		a.segment(s, p)
	}
}

func (a *assembler) emit(s *side, p Packet, datagram bool) {
	data := p.Data
	if room := MaxBytes - a.size; len(data) > room {
		data, a.Truncated = data[:room], true
	}
	if a.Truncated && len(data) == 0 {
		return
	}
	a.size += len(data)
	if n := len(a.Messages); !datagram && n > 0 && s.cut == 0 && a.Messages[n-1].From == s.name {
		a.Messages[n-1].Data = append(a.Messages[n-1].Data, data...)
		return
	}
	if len(a.Messages) >= maxMessages {
		a.Truncated = true
		return
	}
	m := Message{Time: p.Time, From: s.name, Data: slices.Clone(data), Missing: s.cut}
	if s.cut = 0; datagram {
		m.Cut = p.Len - len(p.Data)
	}
	a.Messages = append(a.Messages, m)
}
