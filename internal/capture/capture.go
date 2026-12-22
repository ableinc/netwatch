// Package capture delivers frames from a network interface or a pcap file.
package capture

import (
	"context"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// Frame is one captured frame. Data is only valid during the handler call.
type Frame struct {
	Data    []byte
	Time    time.Time
	WireLen int
	VLAN    uint16 // tag stripped by the kernel, if any
}

// Handler receives frames from a Source on a single goroutine.
type Handler interface {
	Frame(Frame)
	// Flush is called when the source goes idle or finishes a block.
	Flush()
}

// Stats are cumulative source counters.
type Stats struct {
	Received uint64 `json:"received"`
	Dropped  uint64 `json:"dropped"` // lost in the kernel before we saw them
}

// Source produces frames until its context ends or its input is exhausted.
type Source interface {
	LinkType() decode.LinkType
	Run(ctx context.Context, h Handler) error
	Stats() Stats
	Close() error
}
