package engine

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/store"
)

const maxAnswers = 4 // kept of one lookup

// lookup is an answered DNS query.
type lookup struct {
	client netip.Addr
	mac    decode.MAC
	name   string
	typ    uint16
	store.Lookup
}

// newLookup sums up a DNS response sent in p, if it says something about a name.
func newLookup(p *decode.Packet, m *decode.DNSMessage) (l lookup, ok bool) {
	if !m.Response || m.Truncated || len(m.Questions) != 1 || m.Questions[0].Name == "" {
		return l, false
	}
	q := m.Questions[0]
	l = lookup{client: p.Dst, mac: p.DstMAC, name: q.Name, typ: q.Type, Lookup: store.Lookup{Times: 1, First: p.Time, Last: p.Time}}
	switch m.RCode {
	case 0:
		l.Outcome, l.Answers = answers(q.Type, m)
	case 3:
		l.Outcome = store.LookupMissing
	default:
		l.Outcome = store.LookupFailed
	}
	return l, true
}

func answers(typ uint16, m *decode.DNSMessage) (store.Outcome, string) {
	var out []string
	blocked := true
	for _, r := range m.Records {
		if r.Type != typ {
			continue
		}
		s := r.Target
		if r.Addr.IsValid() {
			s = r.Addr.String()
		}
		blocked = blocked && r.Addr.IsValid() && r.Addr.IsUnspecified()
		if s != "" && len(out) < maxAnswers && !slices.Contains(out, s) {
			out = append(out, strings.ReplaceAll(s, " ", "_"))
		}
	}
	switch {
	case len(out) > 0 && blocked:
		return store.LookupBlocked, strings.Join(out, " ")
	case len(out) > 0:
		return store.LookupOK, strings.Join(out, " ")
	case typ != decode.TypeA && typ != decode.TypeAAAA && m.Answers > 0:
		return store.LookupOK, "" // of a type that is not decoded
	}
	return store.LookupEmpty, ""
}

// lookup counts l for the device that asked. It runs in the brain.
func (e *Engine) lookup(l *lookup) {
	if l.client.IsMulticast() || !e.nets.IsLocal(l.client) {
		return
	}
	k := store.LookupKey{Device: e.registry.Resolve(l.client, l.mac, e.nets.IsOnLink(l.client)), Name: l.name, Type: l.typ}
	e.pending.Lookups[k] = e.pending.Lookups[k].Add(l.Lookup)
}

// Lookups tells whether DNS lookups are stored, and for how long.
func (e *Engine) Lookups() (on bool, keep time.Duration) {
	c := e.opts.Config
	return c.Enrich.DNSLookups, time.Duration(c.Storage.LookupDays) * 24 * time.Hour
}
