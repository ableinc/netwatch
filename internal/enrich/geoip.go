package enrich

import (
	"cmp"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/ableinc/netwatch/internal/geoip"
)

// Location is what an offline database knows about an address.
type Location struct {
	Country string
	ASN     uint32
	ASOrg   string
}

// GeoSource describes where one kind of location data comes from.
type GeoSource struct {
	Source string `json:"source"` // "built-in" or a file path
	Date   string `json:"date"`
}

// GeoIP resolves addresses with the built-in table, or with MaxMind-format
// files that replace either half of it. A nil *GeoIP is valid and knows nothing.
type GeoIP struct {
	builtin      *geoip.Table
	country, asn *maxminddb.Reader
	sources      map[string]GeoSource
}

// OpenGeoIP prepares lookups. An empty path selects the built-in table.
func OpenGeoIP(countryPath, asnPath string) (*GeoIP, error) {
	g := &GeoIP{sources: map[string]GeoSource{}}
	for _, o := range []struct {
		kind, path string
		dst        **maxminddb.Reader
	}{{"country", countryPath, &g.country}, {"operator", asnPath, &g.asn}} {
		if o.path == "" {
			g.sources[o.kind] = GeoSource{"built-in", geoip.Date()}
			continue
		}
		r, err := maxminddb.Open(o.path)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("opening GeoIP database %s: %w", o.path, err)
		}
		*o.dst = r
		g.sources[o.kind] = GeoSource{filepath.Clean(o.path), time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC().Format(time.DateOnly)}
	}
	if g.country == nil || g.asn == nil {
		var err error
		if g.builtin, err = geoip.Load(); err != nil {
			g.Close()
			return nil, err
		}
	}
	return g, nil
}

// Sources describes the data in use, keyed by "country" and "operator".
func (g *GeoIP) Sources() map[string]GeoSource {
	if g == nil {
		return map[string]GeoSource{}
	}
	return g.sources
}

// CountrySource identifies the origin of country data, or "" without any. It
// stays the same when the data is merely refreshed.
func (g *GeoIP) CountrySource() string { return g.Sources()["country"].Source }

// Lookup returns the location of a public address.
func (g *GeoIP) Lookup(a netip.Addr) (l Location) {
	if g == nil || !a.IsGlobalUnicast() || a.IsPrivate() {
		return l
	}
	if g.builtin != nil {
		var op geoip.Operator
		l.Country, op = g.builtin.Lookup(a)
		l.ASN, l.ASOrg = op.ASN, op.Org
	}
	if g.country != nil {
		l.Country = ""
		_ = g.country.Lookup(a).DecodePath(&l.Country, "country", "iso_code")
	}
	if g.asn != nil {
		// GeoLite2-ASN has these fields at the top level, Merged-IP under "asn".
		type operator struct {
			ASN uint32 `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		var flat, nested operator
		res := g.asn.Lookup(a)
		_ = res.Decode(&flat)
		if flat.ASN == 0 {
			_ = res.DecodePath(&nested, "asn")
		}
		op := cmp.Or(flat, nested)
		l.ASN, l.ASOrg = op.ASN, op.Org
	}
	return l
}

// Close releases the databases.
func (g *GeoIP) Close() {
	if g == nil {
		return
	}
	for _, r := range []*maxminddb.Reader{g.country, g.asn} {
		if r != nil {
			_ = r.Close()
		}
	}
}
