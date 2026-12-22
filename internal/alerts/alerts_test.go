package alerts

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/flows"
)

var (
	t0  = time.Unix(1700000000, 0)
	dev = discovery.Device{ID: "d1", FirstSeen: t0.Add(-24 * time.Hour)}
)

func engine(mod func(*Options)) *Engine {
	o := Options{Learning: time.Hour, Started: t0.Add(-24 * time.Hour), Rules: Rules{CooldownSec: 3600, UploadMinBytes: 1000, UploadFactor: 5}}
	if mod != nil {
		mod(&o)
	}
	return New(o)
}

func out(country string, server string) *flows.Record {
	return &flows.Record{Flow: flows.Flow{Client: netip.MustParseAddr("192.168.1.2"), Server: netip.MustParseAddr(server), App: "https"},
		Direction: flows.DirOut, ClientDevice: "d1", Country: country}
}

func has(as []Alert, kind string) bool {
	for _, a := range as {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

func TestNewDevice(t *testing.T) {
	c := discovery.Change{Kind: discovery.ChangeNew, Time: t0, Device: dev}
	e := engine(nil)
	if !has(e.Change(c), "new_device") {
		t.Error("no alert")
	}
	if has(e.Change(c), "new_device") {
		t.Error("cooldown ignored")
	}
	c.Time = t0.Add(2 * time.Hour)
	if !has(e.Change(c), "new_device") {
		t.Error("cooldown never ends")
	}
	if e = engine(func(o *Options) { o.Started = t0.Add(-time.Minute) }); len(e.Change(c)) != 1 {
		t.Error("alert expected after the initial inventory")
	}
	c.Time = t0
	if e = engine(func(o *Options) { o.Started = t0.Add(-time.Minute) }); len(e.Change(c)) != 0 {
		t.Error("existing network reported as new devices")
	}
	e = engine(nil)
	e.SetRules(Rules{Disabled: []string{"new_device"}})
	if len(e.Change(c)) != 0 {
		t.Error("disabled rule fired")
	}
}

func TestAddressChangesDuringInitialInventory(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.99")
	extra := discovery.Change{Kind: discovery.ChangeAddr, Time: t0, Device: dev, IP: ip}
	moved := discovery.Change{Kind: discovery.ChangeMoved, Time: t0, Device: dev, IP: ip, Other: "d2"}
	if e := engine(func(o *Options) { o.Started = t0.Add(-3 * time.Second) }); len(e.Change(extra)) != 0 || !has(e.Change(moved), "ip_change") {
		t.Error("want only the takeover reported while taking inventory")
	}
	if !has(engine(nil).Change(extra), "ip_change") {
		t.Error("no alert after the inventory")
	}
}

func TestNewCountryLearnsQuietly(t *testing.T) {
	e := engine(func(o *Options) { o.Known = []Learned{{"d1", "country", "NL"}} })
	young := dev
	young.ID, young.FirstSeen = "d2", t0
	if len(e.Flow(dev, out("NL", "1.2.3.4"), true, 0, t0)) != 0 || len(e.Flow(young, out("DE", "1.2.3.4"), true, 0, t0)) != 0 {
		t.Error("known country or new device alerted")
	}
	if !has(e.Flow(dev, out("DE", "1.2.3.4"), true, 0, t0), "new_country") {
		t.Error("no alert for a new country")
	}
	if l := e.TakeLearned(); len(l) != 2 || len(e.TakeLearned()) != 0 {
		t.Errorf("learned %v", l)
	}
}

func TestNewCountryDataLearnsAgain(t *testing.T) {
	// A long-known device, but countries only became available now.
	e := engine(func(o *Options) { o.CountriesSince = time.Time{} })
	e.Start(t0)
	if len(e.Flow(dev, out("NL", "1.2.3.4"), true, 0, t0.Add(time.Minute))) != 0 {
		t.Error("alert while learning")
	}
	later := t0.Add(2 * time.Hour)
	if len(e.Flow(dev, out("NL", "1.2.3.4"), true, 0, later)) != 0 || !has(e.Flow(dev, out("DE", "1.2.3.4"), true, 0, later), "new_country") {
		t.Error("learned countries not used")
	}
}

func TestUploadSpike(t *testing.T) {
	e := engine(nil)
	r := out("", "1.2.3.4")
	for m := range 20 {
		if as := e.Flow(dev, r, false, 500, t0.Add(time.Duration(m)*time.Minute)); len(as) != 0 {
			t.Fatalf("minute %d: %+v", m, as)
		}
	}
	if as := e.Flow(dev, r, false, 1400, t0.Add(20*time.Minute)); len(as) != 0 {
		t.Error("3x the baseline is below the factor of 5")
	}
	if as := e.Flow(dev, r, false, 5000, t0.Add(20*time.Minute)); !has(as, "upload_spike") {
		t.Error("spike missed")
	}
	e = engine(nil)
	if as := e.Flow(dev, r, false, 1e9, t0); len(as) != 0 {
		t.Error("spike judged without history")
	}
}

func TestResolverSensitiveBlocklist(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bl.txt")
	if err := os.WriteFile(p, []byte("# comment\n203.0.113.0/24 note\n2001:db8::1\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bl, err := LoadBlocklist([]string{p})
	if err != nil || bl.Len() != 2 {
		t.Fatal(bl, err)
	}
	router := netip.MustParseAddr("192.168.1.1")
	e := engine(func(o *Options) { o.Blocklist = bl })
	dns := out("", "8.8.8.8")
	dns.App = "dns"
	if has(e.Flow(dev, dns, true, 0, t0), "unusual_resolver") {
		t.Error("alerted without knowing any resolver")
	}
	e.LearnResolver(router)
	if !has(e.Flow(dev, dns, true, 0, t0), "unusual_resolver") {
		t.Error("unusual resolver missed")
	}
	dns.Client = router // the router itself forwards queries upstream
	if has(e.Flow(dev, dns, true, 0, t0.Add(2*time.Hour)), "unusual_resolver") {
		t.Error("alerted on the network's own resolver")
	}
	if !has(e.Flow(dev, out("", "203.0.113.77"), true, 0, t0), "blocklist") || has(e.Flow(dev, out("", "203.0.114.1"), true, 0, t0), "blocklist") {
		t.Error("blocklist")
	}
	s := out("", "1.2.3.4")
	s.Sensitive = "password"
	if as := e.Flow(dev, s, false, 0, t0); !has(as, "sensitive_plaintext") || as[0].Severity != High {
		t.Errorf("sensitive: %+v", as)
	}
	if err := os.WriteFile(p, []byte("not-an-ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBlocklist([]string{p}); err == nil {
		t.Error("bad blocklist accepted")
	}
}

func TestInheritKeepsWhatIsNormal(t *testing.T) {
	now := time.Unix(1700000000, 0)
	e := engine(nil)
	e.Start(now.Add(-48 * time.Hour))
	old := discovery.Device{ID: "relay", FirstSeen: now.Add(-48 * time.Hour)}
	r := out("DE", "198.51.100.1")
	r.ClientDevice = old.ID
	e.Flow(old, r, true, 0, now)
	for _, to := range []string{"behind", "real"} {
		from := map[string]string{"behind": "relay", "real": "behind"}[to]
		e.Inherit(from, to, to == "real")
		d := discovery.Device{ID: to, FirstSeen: old.FirstSeen}
		r.ClientDevice = to
		if as := e.Flow(d, r, true, 0, now); has(as, "new_country") {
			t.Errorf("%s: a known country raised %+v", to, as)
		}
	}
	if len(e.known["relay"]) == 0 || len(e.known["behind"]) != 0 {
		t.Error("only a merged device should be forgotten")
	}
	as := e.Change(discovery.Change{Kind: discovery.ChangeNew, Time: now, Device: discovery.Device{ID: "x"}, Relay: "ext"})
	if len(as) != 1 || as[0].Detail != "Connected through ext." {
		t.Errorf("new device behind a relay: %+v", as)
	}
	for _, k := range []string{discovery.ChangeSplit, discovery.ChangeMerged} {
		if as := e.Change(discovery.Change{Kind: k, Time: now, Device: old}); len(as) != 0 {
			t.Errorf("%s raised %+v", k, as)
		}
	}
}
