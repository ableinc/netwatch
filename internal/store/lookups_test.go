package store

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/discovery"
)

func TestLookups(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	at := func(d time.Duration, o Outcome, answers string) Lookup {
		return Lookup{Times: 1, First: t0.Add(d), Last: t0.Add(d), Outcome: o, Answers: answers}
	}
	write := func(b Batch) {
		t.Helper()
		if err := s.Write(ctx, &b); err != nil {
			t.Fatal(err)
		}
	}
	list := func(device string, q LookupQuery) (out []string, total int) {
		t.Helper()
		ls, total, err := s.Lookups(ctx, device, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range ls {
			out = append(out, fmt.Sprint(l.Name, l.Types, l.Outcome, l.Answers, l.Times, l.First.Sub(t0), l.Last.Sub(t0)))
		}
		return out, total
	}
	want := func(device string, q LookupQuery, total int, lines ...string) {
		t.Helper()
		if got, n := list(device, q); !slices.Equal(got, lines) || n != total {
			t.Errorf("%s %+v: %d\n got %q\nwant %q", device, q, n, got, lines)
		}
	}
	a, a6, b := LookupKey{"d", "a", 1}, LookupKey{"d", "a", 28}, LookupKey{"d", "b", 1}
	write(Batch{Lookups: map[LookupKey]Lookup{a: at(time.Minute, LookupOK, "192.0.2.1"), a6: at(time.Minute, LookupEmpty, ""), b: at(0, LookupBlocked, "0.0.0.0")}})
	want("d", LookupQuery{}, 2, "a[1 28] ok [192.0.2.1] 1 1m0s 1m0s", "b[1] blocked [0.0.0.0] 1 0s 0s")
	want("d", LookupQuery{Limit: 1}, 2, "a[1 28] ok [192.0.2.1] 1 1m0s 1m0s")
	want("d", LookupQuery{Problems: true}, 1, "b[1] blocked [0.0.0.0] 1 0s 0s")
	want("d", LookupQuery{Text: "2.0.2"}, 0+1, "a[1 28] ok [192.0.2.1] 1 1m0s 1m0s")
	want("d", LookupQuery{Text: "%"}, 0)
	want("other", LookupQuery{}, 0)
	// The latest result counts, also over those of other types from an earlier attempt,
	// and whatever the order in which they are written.
	write(Batch{Lookups: map[LookupKey]Lookup{a6: at(time.Hour, LookupMissing, "")}})
	write(Batch{Lookups: map[LookupKey]Lookup{a6: at(time.Second, LookupOK, "2001:db8::1")}})
	want("d", LookupQuery{Text: "a"}, 1, "a[1 28] missing [] 3 1s 1h0m0s")
	// Two entries that turn out to be one device.
	write(Batch{Devices: []discovery.Device{{ID: "d"}, {ID: "e"}}, Lookups: map[LookupKey]Lookup{{"e", "b", 1}: at(time.Hour, LookupOK, "192.0.2.7")}, Moves: []Move{{From: "d", To: "e"}}})
	want("d", LookupQuery{}, 0)
	want("e", LookupQuery{Text: "b"}, 1, "b[1] ok [192.0.2.7] 2 0s 1h0m0s")

	many := map[LookupKey]Lookup{}
	for i := range maxLookups + 5 {
		many[LookupKey{"flood", fmt.Sprint("n", i), 1}] = at(time.Duration(i)*time.Second, LookupMissing, "")
	}
	write(Batch{Lookups: many})
	c := config.Default().Storage
	if err := s.Retain(ctx, t0.Add(4*time.Hour), c); err != nil {
		t.Fatal(err)
	}
	if got, n := list("flood", LookupQuery{Limit: 1}); n != maxLookups || got[0][:6] != "n10004" {
		t.Errorf("%d names kept, latest %s", n, got[0])
	}
	if _, n := list("e", LookupQuery{}); n != 2 {
		t.Errorf("%d names of another device kept, want 2", n)
	}
	if err := s.Retain(ctx, t0.AddDate(0, 0, c.LookupDays).Add(2*time.Hour), c); err != nil {
		t.Fatal(err)
	}
	if _, n := list("e", LookupQuery{}); n != 0 {
		t.Errorf("%d names kept past their time", n)
	}
}

func TestLookupAdd(t *testing.T) {
	early, late := Lookup{1, t0, t0, LookupOK, "x"}, Lookup{2, t0.Add(1), t0.Add(2), LookupMissing, ""}
	want := Lookup{3, t0, t0.Add(2), LookupMissing, ""}
	if x, y := early.Add(late), late.Add(early); x != want || y != want {
		t.Errorf("%+v %+v", x, y)
	}
	if x := (Lookup{}).Add(early); x != early {
		t.Errorf("%+v", x)
	}
}
