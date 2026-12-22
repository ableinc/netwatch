// Command geoipgen builds the location table embedded by internal/geoip from the
// CSV files of https://github.com/sapics/ip-location-db. The table is dated by
// the oldest input file's modification time, so download with "curl -R".
//
//	go run ./tools/geoipgen -country user4.csv,user6.csv -asn asn4.csv,asn6.csv
package main

import (
	"cmp"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/geoip"
)

var (
	isCountry = regexp.MustCompile(`^[A-Z]{2}$`)
	oldest    time.Time
)

func main() {
	log.SetFlags(0)
	out := flag.String("o", "internal/geoip/geoip.bin.gz", "output file")
	country := flag.String("country", "", "comma-separated country CSV files")
	asn := flag.String("asn", "", "comma-separated ASN CSV files")
	flag.Parse()

	var cs []geoip.CountryRange
	each(*country, 3, func(from, to netip.Addr, row []string) {
		if isCountry.MatchString(row[2]) && row[2] != "ZZ" {
			cs = append(cs, geoip.CountryRange{From: from, To: to, Country: row[2]})
		}
	})
	var as []geoip.OperatorRange
	each(*asn, 4, func(from, to netip.Addr, row []string) {
		n, err := strconv.ParseUint(row[2], 10, 32)
		if err != nil {
			log.Fatalf("bad AS number %q", row[2])
		}
		if n != 0 {
			as = append(as, geoip.OperatorRange{From: from, To: to, Operator: geoip.Operator{ASN: uint32(n), Org: decode.CleanText([]byte(row[3]), 80)}})
		}
	})
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	date := oldest.UTC().Format(time.DateOnly)
	if err := cmp.Or(geoip.Write(f, date, cs, as), f.Close()); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d country ranges, %d operator ranges, data from %s\n", len(cs), len(as), date)
}

func each(files string, columns int, fn func(from, to netip.Addr, row []string)) {
	for path := range strings.SplitSeq(files, ",") {
		f, err := os.Open(path)
		if err != nil {
			log.Fatal(err)
		}
		st, err := f.Stat()
		if err != nil {
			log.Fatal(err)
		}
		if oldest.IsZero() || st.ModTime().Before(oldest) {
			oldest = st.ModTime()
		}
		r := csv.NewReader(f)
		r.FieldsPerRecord = columns
		rows, err := r.ReadAll()
		f.Close()
		if err != nil {
			log.Fatalf("%s: %v", path, err)
		}
		if len(rows) < 50000 {
			log.Fatalf("%s: only %d rows, refusing to build a partial table", path, len(rows))
		}
		for _, row := range rows {
			from, err1 := netip.ParseAddr(row[0])
			to, err2 := netip.ParseAddr(row[1])
			if err := cmp.Or(err1, err2); err != nil {
				log.Fatalf("%s: %v", path, err)
			}
			fn(from, to, row)
		}
	}
}
