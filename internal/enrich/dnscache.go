// Package enrich adds meaning to flows: names, protocols and locations.
package enrich

import (
	"net/netip"
	"sync"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
)

// Applications cache answers past their TTL, so keep mappings a little longer.
const (
	dnsGrace  = 5 * time.Minute
	dnsMaxTTL = 24 * time.Hour
)

type dnsKey struct{ client, addr netip.Addr }

type dnsEntry struct {
	name    string
	expires time.Time
}

// DNSCache maps addresses back to the names that resolved to them. Memory is
// bounded by two generations: when the current one fills up, the older is
// discarded. It is safe for concurrent use.
type DNSCache struct {
	mu       sync.RWMutex
	max      int
	cur, old map[dnsKey]dnsEntry
}

// NewDNSCache returns a cache holding at most about max mappings.
func NewDNSCache(max int) *DNSCache {
	return &DNSCache{max: max/2 + 1, cur: map[dnsKey]dnsEntry{}, old: map[dnsKey]dnsEntry{}}
}

// Add records the answers of a response sent to client.
func (c *DNSCache) Add(client netip.Addr, m *decode.DNSMessage, now time.Time) {
	if !m.Response || m.RCode != 0 || len(m.Questions) == 0 {
		return
	}
	// Name the address after what was asked for, not the end of a CNAME chain.
	q := m.Questions[0]
	if q.Name == "" || (q.Type != decode.TypeA && q.Type != decode.TypeAAAA) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range m.Records {
		if r.Type != decode.TypeA && r.Type != decode.TypeAAAA {
			continue
		}
		e := dnsEntry{q.Name, now.Add(min(time.Duration(r.TTL)*time.Second, dnsMaxTTL) + dnsGrace)}
		// The entry without a client covers hosts behind a forwarding resolver.
		for _, k := range []dnsKey{{client, r.Addr}, {netip.Addr{}, r.Addr}} {
			if len(c.cur) >= c.max {
				c.old, c.cur = c.cur, make(map[dnsKey]dnsEntry, c.max)
			}
			c.cur[k] = e
		}
	}
}

// Lookup returns the name client most likely used to reach addr.
func (c *DNSCache) Lookup(client, addr netip.Addr, now time.Time) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, k := range []dnsKey{{client, addr}, {netip.Addr{}, addr}} {
		for _, m := range []map[dnsKey]dnsEntry{c.cur, c.old} {
			if e, ok := m[k]; ok {
				if now.Before(e.expires) {
					return e.name
				}
				break
			}
		}
	}
	return ""
}

// Len returns the number of stored mappings.
func (c *DNSCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.cur) + len(c.old)
}
