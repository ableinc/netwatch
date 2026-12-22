package enrich

import (
	"fmt"
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Location is what an offline database knows about an address.
type Location struct {
	Country string
	ASN     uint32
	ASOrg   string
}

// GeoIP reads user-supplied MaxMind-format databases. A nil *GeoIP is valid and
// knows nothing.
type GeoIP struct{ country, asn *maxminddb.Reader }

// OpenGeoIP opens the given databases; either path may be empty.
func OpenGeoIP(countryPath, asnPath string) (*GeoIP, error) {
	g := &GeoIP{}
	for _, o := range []struct {
		path string
		dst  **maxminddb.Reader
	}{{countryPath, &g.country}, {asnPath, &g.asn}} {
		if o.path == "" {
			continue
		}
		r, err := maxminddb.Open(o.path)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("opening GeoIP database %s: %w", o.path, err)
		}
		*o.dst = r
	}
	return g, nil
}

// Lookup returns the location of a public address.
func (g *GeoIP) Lookup(a netip.Addr) (l Location) {
	if g == nil || !a.IsGlobalUnicast() || a.IsPrivate() {
		return l
	}
	if g.country != nil {
		_ = g.country.Lookup(a).DecodePath(&l.Country, "country", "iso_code")
	}
	if g.asn != nil {
		var rec struct {
			ASN uint32 `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if g.asn.Lookup(a).Decode(&rec) == nil {
			l.ASN, l.ASOrg = rec.ASN, rec.Org
		}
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
