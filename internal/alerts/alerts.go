// Package alerts turns inventory changes and flows into user-facing alerts.
package alerts

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/flows"
)

// Severities.
const (
	Info    = "info"
	Warning = "warning"
	High    = "high"
)

// Alert is a noteworthy event.
type Alert struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"`
	Device   string    `json:"device,omitzero"`
	Title    string    `json:"title"`
	Detail   string    `json:"detail,omitzero"`
	Acked    bool      `json:"acked"`
}

// Rules are the settings that can be changed while running.
type Rules struct {
	Disabled       []string `json:"disabled"`
	CooldownSec    int64    `json:"cooldown_seconds"`
	UploadMinBytes int64    `json:"upload_min_bytes_per_minute"`
	UploadFactor   float64  `json:"upload_factor"`
}

// Learned is something now considered normal for a device.
type Learned struct{ Device, Kind, Key string }

// Options configure an Engine.
type Options struct {
	Rules     Rules
	Learning  time.Duration
	Started   time.Time // when monitoring of this network first began, if known
	Resolvers []netip.Addr
	// FixedResolvers disables learning resolvers from DHCP.
	FixedResolvers bool
	Blocklist      *Blocklist
	Known          []Learned
	// CountriesSince is when the current country data was first used. Devices
	// known before that get a new learning period. Zero means at Start.
	CountriesSince time.Time
}

const (
	maxCooldowns  = 10000
	maxPerDevice  = 2000
	spikeWarmup   = 10  // minutes of history before spikes are judged
	baselineAlpha = 0.1 // weight of the newest minute
)

// Engine evaluates the rules. Except for SetRules, Rules, Started
// and CountriesSince it must be used from a single goroutine.
type Engine struct {
	opts      Options
	mu        sync.Mutex // guards rules, started and countries
	rules     Rules
	started   time.Time
	countries time.Time // see Options.CountriesSince
	resolvers map[netip.Addr]bool
	cooldown  map[string]time.Time
	known     map[string]map[string]bool
	uploads   map[string]*upload
	learned   []Learned
}

type upload struct {
	minute  int64
	bytes   uint64
	mean    float64
	samples int
}

// New returns an engine.
func New(o Options) *Engine {
	e := &Engine{opts: o, rules: o.Rules, started: o.Started, countries: o.CountriesSince, resolvers: map[netip.Addr]bool{}, cooldown: map[string]time.Time{},
		known: map[string]map[string]bool{}, uploads: map[string]*upload{}}
	for _, r := range o.Resolvers {
		e.resolvers[r] = true
	}
	for _, k := range o.Known {
		e.remember(k.Device, k.Kind, k.Key)
	}
	e.learned = nil
	return e
}

// Rules returns the active rules.
func (e *Engine) Rules() Rules {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.rules
	r.Disabled = slices.Clone(r.Disabled)
	return r
}

// SetRules replaces the rules.
func (e *Engine) SetRules(r Rules) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = r
}

// TakeLearned returns what was learned since the last call.
func (e *Engine) TakeLearned() []Learned {
	l := e.learned
	e.learned = nil
	return l
}

// remember records a key and reports whether it was new.
func (e *Engine) remember(device, kind, key string) bool {
	m := e.known[device]
	if m == nil {
		m = map[string]bool{}
		e.known[device] = m
	}
	k := kind + ":" + key
	if m[k] || len(m) >= maxPerDevice {
		return false
	}
	m[k] = true
	e.learned = append(e.learned, Learned{device, kind, key})
	return true
}

// raise appends an alert unless its rule is off or it fired recently.
func (e *Engine) raise(out []Alert, dedup string, a Alert) []Alert {
	e.mu.Lock()
	r := e.rules
	e.mu.Unlock()
	if slices.Contains(r.Disabled, a.Kind) {
		return out
	}
	key := a.Kind + "|" + a.Device + "|" + dedup
	cd := time.Duration(r.CooldownSec) * time.Second
	if last, ok := e.cooldown[key]; ok && a.Time.Sub(last) < cd {
		return out
	}
	if len(e.cooldown) >= maxCooldowns {
		for k, t := range e.cooldown {
			if a.Time.Sub(t) >= cd {
				delete(e.cooldown, k)
			}
		}
		if len(e.cooldown) >= maxCooldowns {
			clear(e.cooldown) // better a repeated alert than unbounded memory
		}
	}
	e.cooldown[key] = a.Time
	return append(out, a)
}

// newNetwork is how long after the very first start devices are assumed to be
// part of the existing network.
func (e *Engine) newNetwork(now time.Time) bool {
	return now.Sub(e.Started()) < min(e.opts.Learning, 10*time.Minute)
}

// Start records when monitoring began, unless that is already known.
func (e *Engine) Start(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started.IsZero() {
		e.started = now
	}
	if e.countries.IsZero() {
		e.countries = now
	}
}

// Reset forgets what was learned about devices and starts over at now. Rules and
// the network's resolvers stay.
func (e *Engine) Reset(now time.Time) {
	clear(e.cooldown)
	clear(e.known)
	clear(e.uploads)
	e.learned = nil
	e.mu.Lock()
	defer e.mu.Unlock()
	e.started, e.countries = now, now
}

// Started returns when monitoring began.
func (e *Engine) Started() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.started
}

// CountriesSince returns when the current country data was first used.
func (e *Engine) CountriesSince() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.countries
}

// Change evaluates an inventory change.
func (e *Engine) Change(c discovery.Change) []Alert {
	name := c.Device.DisplayName()
	a := Alert{Time: c.Time, Device: c.Device.ID}
	switch c.Kind {
	case discovery.ChangeNew:
		if e.newNetwork(c.Time) || c.Device.Self {
			return nil
		}
		a.Kind, a.Severity, a.Title = "new_device", Warning, "New device: "+name
		if c.Device.RandomMAC {
			a.Detail = "Uses a randomized MAC address, common for phones and laptops. It may be a known device with a new address."
		} else if c.Device.Vendor != "" {
			a.Detail = "Vendor: " + c.Device.Vendor
		}
		if c.Relay != "" {
			a.Detail = strings.TrimSpace(a.Detail + " Connected through " + c.Relay + ".")
		}
	case discovery.ChangeAddr:
		if e.newNetwork(c.Time) {
			return nil // still learning which addresses devices have
		}
		a.Kind, a.Severity, a.Title = "ip_change", Info, fmt.Sprintf("%s now uses %s", name, c.IP)
	case discovery.ChangeMoved:
		a.Kind, a.Severity, a.Title = "ip_change", Warning, fmt.Sprintf("%s moved to %s", c.IP, name)
		a.Detail = "Previously used by " + c.Other + ". Normal after a DHCP lease is reassigned; if it is your router's address, check for ARP spoofing."
	default:
		return nil
	}
	return e.raise(nil, c.IP.String(), a)
}

// Inherit makes everything normal for one device normal for another that turned
// out to share its history, so that correcting an entry raises no alerts. If
// moved is set, the first device no longer exists.
func (e *Engine) Inherit(from, to string, moved bool) {
	for k := range e.known[from] {
		kind, key, _ := strings.Cut(k, ":")
		e.remember(to, kind, key)
	}
	if !moved {
		return
	}
	delete(e.known, from)
	if u := e.uploads[from]; u != nil && e.uploads[to] == nil {
		e.uploads[to] = u
	}
	delete(e.uploads, from)
}

// LearnResolver trusts a DNS server advertised by DHCP.
func (e *Engine) LearnResolver(ip netip.Addr) {
	if !e.opts.FixedResolvers && len(e.resolvers) < 32 {
		e.resolvers[ip] = true
	}
}

// Flow evaluates a flow export on behalf of the local device dev. sent is the
// number of bytes dev sent to the internet since the previous export.
func (e *Engine) Flow(dev discovery.Device, r *flows.Record, first bool, sent uint64, now time.Time) []Alert {
	var out []Alert
	name := dev.DisplayName()
	base := Alert{Time: now, Device: dev.ID}
	peer := r.Domain
	remote, external := r.Remote()
	if peer == "" {
		peer = r.Server.String()
		if external {
			peer = remote.String()
		}
	}
	if first && r.ClientDevice == dev.ID && (r.App == "dns" || r.App == "dot") && r.Direction != flows.DirMulticast &&
		len(e.resolvers) > 0 && !e.resolvers[r.Server] && !e.resolvers[r.Client] {
		a := base
		a.Kind, a.Severity = "unusual_resolver", Warning
		a.Title = fmt.Sprintf("%s uses DNS server %s", name, r.Server)
		a.Detail = "This is not a resolver your network advertises. Some devices hard-code public DNS servers."
		out = e.raise(out, r.Server.String(), a)
	}
	if r.Sensitive != "" {
		a := base
		a.Kind, a.Severity = "sensitive_plaintext", High
		a.Title = fmt.Sprintf("Unencrypted %s between %s and %s", strings.ReplaceAll(r.Sensitive, "_", " "), name, peer)
		a.Detail = fmt.Sprintf("Seen in %s traffic on port %d. This alert does not contain it.", r.App, r.ServerPort)
		out = e.raise(out, r.Sensitive+peer, a)
	}
	if !external {
		return out
	}
	if e.opts.Blocklist.Contains(remote) {
		a := base
		a.Kind, a.Severity = "blocklist", High
		a.Title = fmt.Sprintf("%s exchanged traffic with blocklisted %s", name, remote)
		a.Detail = fmt.Sprintf("%s, %s port %d", r.Direction, r.Transport, r.ServerPort)
		out = e.raise(out, remote.String(), a)
	}
	learning := now.Sub(dev.FirstSeen) < e.opts.Learning
	if r.Country != "" && e.remember(dev.ID, "country", r.Country) && !learning && now.Sub(e.CountriesSince()) >= e.opts.Learning {
		a := base
		a.Kind, a.Severity = "new_country", Warning
		a.Title, a.Detail = fmt.Sprintf("%s contacted a new country: %s", name, r.Country), peer
		out = e.raise(out, r.Country, a)
	}
	if r.ASN != 0 && e.remember(dev.ID, "asn", strconv.Itoa(int(r.ASN))) && !learning {
		a := base
		a.Kind, a.Severity = "new_asn", Info
		a.Title, a.Detail = fmt.Sprintf("%s contacted a new network: AS%d %s", name, r.ASN, r.ASOrg), peer
		out = e.raise(out, strconv.Itoa(int(r.ASN)), a)
	}
	return e.upload(out, base, name, sent)
}

func (e *Engine) upload(out []Alert, a Alert, name string, sent uint64) []Alert {
	u := e.uploads[a.Device]
	minute := a.Time.Unix() / 60
	if u == nil {
		u = &upload{minute: minute}
		e.uploads[a.Device] = u
	}
	u.advance(minute)
	u.bytes += sent
	r := e.Rules()
	if u.samples >= spikeWarmup && u.bytes >= uint64(r.UploadMinBytes) && float64(u.bytes) >= r.UploadFactor*u.mean {
		a.Kind, a.Severity = "upload_spike", Warning
		a.Title = fmt.Sprintf("%s is uploading unusually fast", name)
		a.Detail = fmt.Sprintf("%.1f MB this minute; the usual rate is %.2f MB per minute.", float64(u.bytes)/1e6, u.mean/1e6)
		out = e.raise(out, "", a)
	}
	return out
}

// advance closes past minutes, including silent ones, into the baseline.
func (u *upload) advance(minute int64) {
	for n := 0; u.minute < minute; n++ {
		if n == 120 { // long silence: the baseline has fully decayed
			u.minute = minute
			break
		}
		if u.samples == 0 {
			u.mean = float64(u.bytes)
		} else {
			u.mean += baselineAlpha * (float64(u.bytes) - u.mean)
		}
		u.samples++
		u.bytes = 0
		u.minute++
	}
}

// Blocklist is a set of addresses and networks.
type Blocklist struct {
	set  map[netip.Prefix]bool
	bits []int
}

// LoadBlocklist reads files with one IP or CIDR per line. Text after the first
// field and lines starting with # or ; are ignored.
func LoadBlocklist(paths []string) (*Blocklist, error) {
	b := &Blocklist{set: map[netip.Prefix]bool{}}
	for _, path := range paths {
		if err := b.load(path); err != nil {
			return nil, fmt.Errorf("blocklist: %w", err)
		}
	}
	return b, nil
}

func (b *Blocklist) load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		fields := strings.FieldsFunc(sc.Text(), func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(fields) == 0 || strings.ContainsAny(fields[0][:1], "#;") {
			continue
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil {
			a, aerr := netip.ParseAddr(fields[0])
			if aerr != nil {
				return fmt.Errorf("%s:%d: %q is not an IP address or CIDR", path, n, fields[0])
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		b.set[p.Masked()] = true
		if !slices.Contains(b.bits, p.Bits()) {
			b.bits = append(b.bits, p.Bits())
		}
	}
	return sc.Err()
}

// Len returns the number of entries.
func (b *Blocklist) Len() int { return len(b.set) }

// Contains reports whether a is listed. A nil list contains nothing.
func (b *Blocklist) Contains(a netip.Addr) bool {
	if b == nil {
		return false
	}
	for _, n := range b.bits {
		if p, err := a.Prefix(n); err == nil && b.set[p] {
			return true
		}
	}
	return false
}
