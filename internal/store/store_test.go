package store

import (
	"bytes"
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/flows"
)

var t0 = time.UnixMilli(1700000000000)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "odd name?#%.db")
	s, err := Open(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, p
}

func record(id uint64, last time.Time) flows.Record {
	return flows.Record{Flow: flows.Flow{ID: id, Client: netip.MustParseAddr("192.168.1.10"), Server: netip.MustParseAddr("2001:db8::1"), ClientPort: 40000, ServerPort: 443,
		Start: t0, Last: last, BytesOut: 10, BytesIn: 20, PktsOut: 1, PktsIn: 2, App: "https", Domain: "a_b.example", DomainSrc: "sni", Encrypted: flows.EncYes, State: "established"},
		Transport: "tcp", Direction: flows.DirOut, ClientDevice: "dev1", Country: "NL", ASN: 64500, ASOrg: "Example", PID: 7, Process: "curl", User: "me", Active: true}
}

func TestWriteAndQuery(t *testing.T) {
	s, path := open(t)
	ctx := t.Context()
	want := record(1<<62, t0.Add(time.Minute))
	dev := discovery.Device{ID: "dev1", MAC: "02:00:00:00:00:01", FirstSeen: t0.UTC(), LastSeen: t0.UTC(), Label: "x", Addrs: []discovery.Addr{{IP: want.Client, First: t0.UTC(), Last: t0.UTC()}}, Names: []discovery.Name{}}
	rk, tk := RollupKey{"dev1", 'm', t0.Unix() / 60 * 60}, TopKey{"dev1", "domain", "a.example", t0.Truncate(time.Hour).Unix()}
	b := Batch{Devices: []discovery.Device{dev}, Flows: []flows.Record{want, record(2, t0)},
		Rollups: map[RollupKey]Traffic{rk: {BytesIn: 5, BytesOut: 1, Flows: 1}}, Tops: map[TopKey]Traffic{tk: {BytesIn: 5}},
		Dests: map[DestKey]Contact{{"dev1", "a.example"}: {t0, t0, "DE", "Example"}}, Alerts: []alerts.Alert{{Time: t0, Kind: "new_device", Severity: "info", Device: "dev1", Title: "t"}},
		Learned: []alerts.Learned{{Device: "dev1", Kind: "country", Key: "NL"}}}
	for range 2 { // counters add up; flows and devices are replaced
		if err := s.Write(ctx, &b); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Flows(ctx, FlowQuery{Filter: flows.Filter{Device: "dev1", Text: "a_b"}, Limit: 1})
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("flows: %v\n got %+v\nwant %+v", err, got, want)
	}
	if got, _ := s.Flows(ctx, FlowQuery{Filter: flows.Filter{Text: "a%b"}}); len(got) != 0 {
		t.Error("LIKE wildcard in user text was not escaped")
	}
	if got, _ := s.Flows(ctx, FlowQuery{Filter: flows.Filter{Encrypted: "no"}}); len(got) != 0 {
		t.Error("encrypted filter ignored")
	}
	if ds, err := s.Devices(ctx); err != nil || len(ds) != 1 || !reflect.DeepEqual(ds[0], dev) {
		t.Errorf("devices: %+v %v", ds, err)
	}
	if ps, err := s.Rollup(ctx, "dev1", "m", t0.Add(-time.Hour), t0); err != nil || len(ps) != 1 || ps[0].BytesIn != 10 || ps[0].Flows != 2 {
		t.Errorf("rollup: %+v %v", ps, err)
	}
	if ts, err := s.Tops(ctx, "dev1", "domain", t0, 5); err != nil || len(ts) != 1 || ts[0].BytesIn != 10 {
		t.Errorf("tops: %+v %v", ts, err)
	}
	as, err := s.Alerts(ctx, "", true, 10)
	if err != nil || len(as) != 2 || as[0].ID == as[1].ID {
		t.Fatalf("alerts: %+v %v", as, err)
	}
	if err := s.AckAlert(ctx, as[0].ID); err != nil {
		t.Error(err)
	}
	if as, _ := s.Alerts(ctx, "dev1", true, 10); len(as) != 1 {
		t.Errorf("%d unacked alerts, want 1", len(as))
	}
	if s.AckAlert(ctx, 999) == nil {
		t.Error("acknowledged a missing alert")
	}

	ro, err := OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if ls, err := ro.Learned(ctx); err != nil || len(ls) != 1 {
		t.Errorf("learned: %v %v", ls, err)
	}
	if ds, err := ro.Destinations(ctx, "dev1", 5); err != nil || len(ds) != 1 {
		t.Errorf("destinations: %v %v", ds, err)
	}
}

func TestRetention(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	old, now := t0, t0.AddDate(0, 0, 8)
	b := Batch{Flows: []flows.Record{record(1, old), record(2, now)}, Rollups: map[RollupKey]Traffic{
		{"d", 'm', old.Unix()}: {}, {"d", 'm', now.Unix()}: {}, {"d", 'h', old.Unix()}: {}}}
	if err := s.Write(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(ctx, now, config.Default().Storage); err != nil {
		t.Fatal(err)
	}
	fl, _ := s.Flows(ctx, FlowQuery{})
	m, _ := s.Rollup(ctx, "d", "m", old, now)
	h, _ := s.Rollup(ctx, "d", "h", old, now)
	if len(fl) != 1 || fl[0].ID != 2 || len(m) != 1 || len(h) != 1 {
		t.Errorf("kept %d flows, %d minutes, %d hours", len(fl), len(m), len(h))
	}
}

// Clear must cover every table, also ones added later.
func TestClear(t *testing.T) {
	s, path := open(t)
	ctx := t.Context()
	b := Batch{Devices: []discovery.Device{{ID: "d", Label: "find-me"}}, Flows: []flows.Record{record(1, t0)},
		Rollups: map[RollupKey]Traffic{{"d", 'm', 0}: {}}, Tops: map[TopKey]Traffic{{"d", "app", "x", 0}: {}}, Dests: map[DestKey]Contact{{"d", "x"}: {}},
		Alerts: []alerts.Alert{{Time: t0, Title: "find-me"}}, Learned: []alerts.Learned{{Device: "d"}}, Content: []Packet{{Flow: 1}}, Lookups: map[LookupKey]Lookup{{"d", "find-me", 1}: {}}}
	if err := s.Write(ctx, &b); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"keep", "drop"} {
		if err := s.PutSetting(ctx, k, 1); err != nil {
			t.Fatal(err)
		}
	}
	count := func() map[string]int {
		out := map[string]int{}
		if err := s.query(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'schema_migrations'", nil, func(r *sql.Rows) error {
			var name string
			err := r.Scan(&name)
			out[name] = 0
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for name := range out {
			var n int
			if err := s.r.QueryRow("SELECT count(*) FROM " + name).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[name] = n
		}
		return out
	}
	for name, n := range count() {
		if n == 0 {
			t.Errorf("the test puts nothing into %s", name)
		}
	}
	if err := s.Clear(ctx, "drop"); err != nil {
		t.Fatal(err)
	}
	for name, n := range count() {
		if want := map[string]int{"settings": 1}[name]; n != want {
			t.Errorf("%d rows left in %s, want %d", n, name, want)
		}
	}
	if err := s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{path, path + "-wal"} {
		if b, err := os.ReadFile(f); err != nil || bytes.Contains(b, []byte("find-me")) {
			t.Errorf("%s still has deleted data (or %v)", f, err)
		}
	}
}

func TestMigrations(t *testing.T) {
	s, path := open(t)
	if err := s.PutSetting(t.Context(), "k", []int{1}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(t.Context(), path) // reopening must be a no-op
	if err != nil {
		t.Fatal(err)
	}
	var v []int
	if ok, err := s2.Setting(t.Context(), "k", &v); !ok || err != nil || len(v) != 1 {
		t.Errorf("setting lost: %v %v", ok, err)
	}
	if _, err := s2.w.Exec("INSERT INTO schema_migrations VALUES (99, 0)"); err != nil {
		t.Fatal(err)
	}
	s2.Close()
	if s, err := Open(t.Context(), path); err == nil {
		s.Close()
		t.Error("opened a database from a newer version")
	}
}

// A database from before destinations had a location gets it from its flows.
func TestDestinationLocation(t *testing.T) {
	path, ctx := filepath.Join(t.TempDir(), "n.db"), t.Context()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:1]
	old, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	named, bare, stale := record(1, t0.Add(time.Hour)), record(2, t0), record(3, t0)
	bare.Domain, bare.Country = "", "FR"
	stale.Country, stale.ASOrg = "GB", "Stale"
	if err := old.Write(ctx, &Batch{Flows: []flows.Record{named, bare, stale}}); err != nil {
		t.Fatal(err)
	}
	if _, err := old.w.Exec("INSERT INTO destinations VALUES ('dev1','a_b.example',3,3), ('dev1','2001:db8::1',2,2), ('dev1','gone.example',1,1)"); err != nil {
		t.Fatal(err)
	}
	old.Close()

	migrations = all
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(want ...string) {
		t.Helper()
		ds, err := s.Destinations(ctx, "dev1", 5)
		var got []string
		for _, d := range ds {
			got = append(got, d.Dest+"="+d.Country+"/"+d.ASOrg)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("got %q %v, want %q", got, err, want)
		}
	}
	check("a_b.example=NL/Example", "2001:db8::1=FR/Example", "gone.example=/")

	k := DestKey{"dev1", "gone.example"}
	for _, c := range []Contact{{t0, t0, "SE", "New"}, {t0, t0.Add(time.Hour), "", ""}, {t0, t0.Add(-time.Hour), "GB", "Late"}} {
		if err := s.Write(ctx, &Batch{Dests: map[DestKey]Contact{k: c}}); err != nil {
			t.Fatal(err)
		}
	}
	check("a_b.example=NL/Example", "2001:db8::1=FR/Example", "gone.example=SE/New")
}

func TestMoves(t *testing.T) {
	s, _ := open(t)
	ctx, now := t.Context(), time.UnixMilli(1700000000000)
	flow := func(id uint64, client string, at time.Time) flows.Record {
		r := record(id, at)
		r.ClientDevice, r.ServerDevice, r.Client = "relay", "", netip.MustParseAddr(client)
		return r
	}
	total := Traffic{BytesIn: 10, BytesOut: 1, Flows: 1}
	b := &Batch{
		Devices: []discovery.Device{{ID: "relay"}, {ID: "a"}, {ID: "b"}},
		Flows:   []flows.Record{flow(1, "10.0.0.1", now), flow(2, "10.0.0.2", now), flow(3, "10.0.0.2", now.Add(-time.Hour))},
		Rollups: map[RollupKey]Traffic{{"a", 'd', 86400}: total, {"b", 'd', 86400}: total, {"a", 'd', 0}: total},
		Tops:    map[TopKey]Traffic{{"a", "app", "dns", now.Unix()}: total, {"b", "app", "dns", now.Unix()}: total},
		Dests:   map[DestKey]Contact{{"a", "x"}: {now.Add(-time.Hour), now, "DE", "Old"}, {"b", "x"}: {now, now.Add(time.Hour), "US", "New"}},
		Alerts:  []alerts.Alert{{Time: now, Device: "a", Kind: "new_device"}},
		Learned: []alerts.Learned{{Device: "a", Kind: "asn", Key: "1"}, {Device: "b", Kind: "asn", Key: "1"}, {Device: "a", Kind: "asn", Key: "2"}},
		// In one batch: the address moves to a, which then becomes b.
		Moves: []Move{{From: "relay", To: "a", IP: netip.MustParseAddr("10.0.0.2"), Since: now.Add(-time.Minute)}, {From: "a", To: "b"}},
	}
	if err := s.Write(ctx, b); err != nil {
		t.Fatal(err)
	}
	owner := map[uint64]string{}
	fl, _ := s.Flows(ctx, FlowQuery{})
	for _, f := range fl {
		owner[f.ID] = f.ClientDevice
	}
	if owner[1] != "relay" || owner[2] != "b" || owner[3] != "relay" {
		t.Errorf("flows belong to %v", owner)
	}
	if ds, _ := s.Devices(ctx); len(ds) != 2 {
		t.Errorf("%d devices", len(ds))
	}
	if p, _ := s.Rollup(ctx, "b", "d", time.Time{}, now); len(p) != 2 || p[1].BytesIn != 20 || p[1].Flows != 2 {
		t.Errorf("rollups %+v", p)
	}
	if p, _ := s.Rollup(ctx, "a", "d", time.Time{}, now); len(p) != 0 {
		t.Errorf("left behind: %+v", p)
	}
	if top, _ := s.Tops(ctx, "b", "app", now.Add(-time.Hour), 5); len(top) != 1 || top[0].BytesIn != 20 {
		t.Errorf("tops %+v", top)
	}
	if d, _ := s.Destinations(ctx, "b", 5); len(d) != 1 || !d[0].First.Equal(now.Add(-time.Hour)) || !d[0].Last.Equal(now.Add(time.Hour)) || d[0].Country != "US" || d[0].ASOrg != "New" {
		t.Errorf("destinations %+v", d)
	}
	if as, _ := s.Alerts(ctx, "b", false, 5); len(as) != 1 {
		t.Errorf("alerts %+v", as)
	}
	if l, _ := s.Learned(ctx); len(l) != 2 {
		t.Errorf("learned %+v", l)
	}
}
