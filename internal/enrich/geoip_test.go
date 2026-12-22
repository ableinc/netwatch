package enrich

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// The helpers below encode just enough of the MaxMind DB format for a database
// that gives every address the same record.
type pair struct {
	k string
	v any
}

func mmdbValue(v any) []byte {
	head := func(typ, n int) []byte {
		if typ > 7 {
			return []byte{byte(n), byte(typ - 7)}
		}
		if n >= 29 { // longer sizes continue in the next byte
			return []byte{byte(typ<<5 | 29), byte(n - 29)}
		}
		return []byte{byte(typ<<5 | n)}
	}
	switch v := v.(type) {
	case string:
		return append(head(2, len(v)), v...)
	case uint16:
		return binary.BigEndian.AppendUint16(head(5, 2), v)
	case uint32:
		return binary.BigEndian.AppendUint32(head(6, 4), v)
	case uint64:
		return binary.BigEndian.AppendUint64(head(9, 8), v)
	case []pair:
		b := head(7, len(v))
		for _, p := range v {
			b = append(append(b, mmdbValue(p.k)...), mmdbValue(p.v)...)
		}
		return b
	}
	panic("unsupported type")
}

func mmdb(t *testing.T, record []pair) string {
	t.Helper()
	b := []byte{0, 0, 17, 0, 0, 17} // one node; both branches point at data offset 0
	b = append(b, make([]byte, 16)...)
	b = append(b, mmdbValue(record)...)
	b = append(b, "\xab\xcd\xefMaxMind.com"...)
	b = append(b, mmdbValue([]pair{{"binary_format_major_version", uint16(2)}, {"binary_format_minor_version", uint16(0)}, {"build_epoch", uint64(1700000000)},
		{"database_type", "Test"}, {"ip_version", uint16(4)}, {"node_count", uint32(1)}, {"record_size", uint16(24)}})...)
	p := filepath.Join(t.TempDir(), "t.mmdb")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGeoIP(t *testing.T) {
	operator := []pair{{"autonomous_system_number", uint32(64500)}, {"autonomous_system_organization", "Test Net"}}
	country := pair{"country", []pair{{"iso_code", "NZ"}}}
	countryDB, flat, merged := mmdb(t, []pair{country}), mmdb(t, operator), mmdb(t, []pair{country, {"asn", operator}})
	google, mine := Location{"US", 15169, "Google LLC"}, Location{"NZ", 64500, "Test Net"}
	for _, tt := range []struct {
		name, country, asn string
		want               Location
	}{
		{"built-in", "", "", google},
		{"country file", countryDB, "", Location{"NZ", google.ASN, google.ASOrg}},
		{"operator file", "", flat, Location{"US", mine.ASN, mine.ASOrg}},
		{"both files", countryDB, flat, mine},
		{"Merged-IP layout", merged, merged, mine},
		{"file without operators", merged, countryDB, Location{Country: "NZ"}},
	} {
		g, err := OpenGeoIP(tt.country, tt.asn)
		if err != nil {
			t.Fatal(tt.name, err)
		}
		if got := g.Lookup(netip.MustParseAddr("8.8.8.8")); got != tt.want {
			t.Errorf("%s: %+v", tt.name, got)
		}
		for _, a := range []string{"192.168.1.1", "224.0.0.1", "127.0.0.1", "fe80::1", "fd00::1"} {
			if got := g.Lookup(netip.MustParseAddr(a)); got != (Location{}) {
				t.Errorf("%s: %s resolved to %+v", tt.name, a, got)
			}
		}
		if (g.builtin == nil) != (tt.country != "" && tt.asn != "") {
			t.Errorf("%s: built-in table loaded unnecessarily or missing", tt.name)
		}
		if s := g.Sources()["country"]; tt.country != "" && s != (GeoSource{tt.country, "2023-11-14"}) || tt.country == "" && s.Source != "built-in" {
			t.Errorf("%s: %+v", tt.name, s)
		}
		g.Close()
	}
	if _, err := OpenGeoIP("/does/not/exist", ""); err == nil {
		t.Error("missing file accepted")
	}
	var off *GeoIP
	if off.Lookup(netip.MustParseAddr("8.8.8.8")) != (Location{}) || off.CountrySource() != "" || len(off.Sources()) != 0 {
		t.Error("nil GeoIP not inert")
	}
}
