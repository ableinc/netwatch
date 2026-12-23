package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/content"
)

func TestContent(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	pkt := func(flow uint64, at time.Time, last bool) Packet {
		return Packet{Flow: flow, Last: last, Packet: content.Packet{Time: at, FromClient: true, TCP: true, SYN: last, Seq: 1<<32 - 1, Len: 2000, Data: make([]byte, 1000)}}
	}
	syn := Packet{Flow: 1 << 63, Packet: content.Packet{Time: t0, TCP: true, SYN: true, Data: []byte{}}}
	want := []Packet{syn, pkt(1<<63, t0.Add(time.Microsecond), true)}
	b := Batch{Content: append([]Packet{pkt(2, t0.Add(time.Hour), false)}, want...)}
	if b.Empty() {
		t.Error("batch with content is empty")
	}
	if err := s.Write(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Content(ctx, 1<<63); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\n got %+v\nwant %+v", err, got, want)
	}
	count := func(c config.Plaintext, now time.Time) (n int) {
		t.Helper()
		if err := s.TrimContent(ctx, now, c); err != nil {
			t.Fatal(err)
		}
		if err := s.r.QueryRow("SELECT count(*) FROM content").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	c := config.Plaintext{MaxBytes: 1e6, Keep: time.Hour}
	if n := count(c, t0.Add(time.Hour)); n != 3 {
		t.Errorf("%d packets kept, want all 3", n)
	}
	if n := count(c, t0.Add(time.Hour+time.Second)); n != 1 {
		t.Errorf("%d packets kept past their time, want 1", n)
	}
	if err := s.Write(ctx, &Batch{Content: []Packet{pkt(3, t0.Add(time.Hour), false), pkt(4, t0.Add(time.Hour), false)}}); err != nil {
		t.Fatal(err)
	}
	c.MaxBytes = 2 * (1000 + rowBytes)
	if n := count(c, t0); n != 2 {
		t.Errorf("%d packets kept beyond the size limit, want 2", n)
	}
	if got, _ := s.Content(ctx, 2); len(got) != 0 {
		t.Error("the oldest packet was not the one deleted")
	}
}
