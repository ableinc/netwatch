package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// Outcome is the result of a DNS lookup.
type Outcome uint8

// Outcomes, from the one that says most about a name to the one that says least.
// They are stored; do not renumber them.
const (
	LookupOK      Outcome = iota
	LookupBlocked         // answered with 0.0.0.0 or ::, as filtering DNS servers do
	LookupMissing         // the name does not exist
	LookupFailed          // the server refused or had an error
	LookupEmpty           // the name exists, but not with the type asked for
)

func (o Outcome) String() string {
	return [...]string{"ok", "blocked", "missing", "failed", "empty"}[min(o, LookupEmpty)]
}

// MarshalText implements encoding.TextMarshaler.
func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// LookupKey addresses what a device asked for.
type LookupKey struct {
	Device, Name string
	Type         uint16 // of the DNS record
}

// Lookup counts lookups and holds the latest result.
type Lookup struct {
	Times       uint64
	First, Last time.Time
	Outcome     Outcome
	Answers     string // separated by spaces
}

// Add combines two lookups of the same key.
func (l Lookup) Add(o Lookup) Lookup {
	if l.Times == 0 {
		return o
	}
	if o.Last.Before(l.Last) {
		l, o = o, l
	}
	o.Times += l.Times
	if l.First.Before(o.First) {
		o.First = l.First
	}
	return o
}

// maxLookups is how many names and types are kept per device. Malware and
// tunnels can ask for a new name every time.
const maxLookups = 10000

const addLookup = ` ON CONFLICT DO UPDATE SET times=times+excluded.times, first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen),
	outcome=iif(excluded.last_seen>=last_seen, excluded.outcome, outcome), answers=iif(excluded.last_seen>=last_seen, excluded.answers, answers)`

// NameLookups sums up what a device asked about one name.
type NameLookups struct {
	Name    string    `json:"name"`
	Types   []uint16  `json:"types"`
	Outcome Outcome   `json:"outcome"`
	Answers []string  `json:"answers"`
	Times   uint64    `json:"times"`
	First   time.Time `json:"first_seen"`
	Last    time.Time `json:"last_seen"`
}

// LookupQuery selects lookups.
type LookupQuery struct {
	Text     string // substring of the name or an answer
	Problems bool   // only what did not get an answer
	Limit    int
}

// together is how close lookups of several types for one name are if they
// belong to the same attempt. Programs ask for IPv4 and IPv6 at once.
const together = 10 * time.Second

// Lookups returns the names a device looked up, most recent first, and how many
// match in total.
func (s *Store) Lookups(ctx context.Context, device string, q LookupQuery) ([]NameLookups, int, error) {
	byName := map[string]*NameLookups{}
	var all []*NameLookups
	err := s.query(ctx, "SELECT name, type, first_seen, last_seen, times, outcome, answers FROM lookups WHERE device=? ORDER BY last_seen DESC, name, type", []any{device}, func(r *sql.Rows) error {
		var name, answers string
		var typ uint16
		var first, last int64
		var times uint64
		var outcome Outcome
		if err := r.Scan(&name, &typ, &first, &last, &times, &outcome, &answers); err != nil {
			return err
		}
		n := byName[name]
		if n == nil { // the latest
			n = &NameLookups{Name: name, Outcome: outcome, Answers: []string{}, First: time.UnixMilli(first), Last: time.UnixMilli(last)}
			byName[name] = n
			all = append(all, n)
		}
		n.Types = append(n.Types, typ)
		n.Times = max(n.Times, times) // not the sum: one attempt often asks for several types
		if t := time.UnixMilli(first); t.Before(n.First) {
			n.First = t
		}
		if n.Last.Sub(time.UnixMilli(last)) <= together {
			n.Outcome = min(n.Outcome, outcome)
			n.Answers = append(n.Answers, strings.Fields(answers)...)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	out, total := []NameLookups{}, 0
	text := strings.ToLower(q.Text)
	for _, n := range all {
		if q.Problems && (n.Outcome == LookupOK || n.Outcome == LookupEmpty) ||
			!strings.Contains(n.Name, text) && !slices.ContainsFunc(n.Answers, func(a string) bool { return strings.Contains(a, text) }) {
			continue
		}
		if total++; q.Limit == 0 || len(out) < q.Limit {
			slices.SortFunc(n.Types, cmp.Compare[uint16])
			out = append(out, *n)
		}
	}
	return out, total, nil
}
