package store

import (
	"net/netip"
	"path/filepath"
	"reflect"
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
		Dests: map[DestKey][2]time.Time{{"dev1", "a.example"}: {t0, t0}}, Alerts: []alerts.Alert{{Time: t0, Kind: "new_device", Severity: "info", Device: "dev1", Title: "t"}},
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
