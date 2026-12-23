package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/content"
)

// Packet is a packet of a plaintext flow.
type Packet struct {
	Flow uint64
	content.Packet
	Last bool // the limit was reached; the flow may go on
}

const (
	flagClient = 1 << iota
	flagTCP
	flagSYN
	flagLast
)

func (p *Packet) flags() (n int) {
	for flag, set := range map[int]bool{flagClient: p.FromClient, flagTCP: p.TCP, flagSYN: p.SYN, flagLast: p.Last} {
		if set {
			n |= flag
		}
	}
	return n
}

// Content returns what was kept of a flow, in order of time.
func (s *Store) Content(ctx context.Context, flow uint64) ([]Packet, error) {
	var out []Packet
	err := s.query(ctx, "SELECT ts, flags, seq, len, data FROM content WHERE flow=? ORDER BY ts, id", []any{int64(flow)}, func(r *sql.Rows) error {
		p := Packet{Flow: flow}
		var ts int64
		var flags int
		err := r.Scan(&ts, &flags, &p.Seq, &p.Len, &p.Data)
		p.Time = time.UnixMicro(ts)
		p.FromClient, p.TCP, p.SYN, p.Last = flags&flagClient != 0, flags&flagTCP != 0, flags&flagSYN != 0, flags&flagLast != 0
		out = append(out, p)
		return err
	})
	return out, err
}

// rowBytes approximates what a packet takes up besides its data.
const rowBytes = 64

// TrimContent deletes content that is too old, then the oldest beyond the size limit.
func (s *Store) TrimContent(ctx context.Context, now time.Time, c config.Plaintext) error {
	if _, err := s.w.ExecContext(ctx, "DELETE FROM content WHERE ts < ?", now.Add(-c.Keep).UnixMicro()); err != nil {
		return err
	}
	_, err := s.w.ExecContext(ctx, `DELETE FROM content WHERE id <= (SELECT max(id) FROM (
		SELECT id, sum(length(data)+?) OVER (ORDER BY id DESC) AS size FROM content) WHERE size > ?)`, rowBytes, c.MaxBytes)
	return err
}
