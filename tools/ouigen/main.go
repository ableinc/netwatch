// Command ouigen converts the IEEE registration authority CSV files (oui.csv,
// mam.csv, oui36.csv) into the compact table embedded by internal/discovery.
//
//	go run ./tools/ouigen -o internal/discovery/oui.tsv.gz oui.csv mam.csv oui36.csv
package main

import (
	"cmp"
	"compress/gzip"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
)

func main() {
	log.SetFlags(0)
	out := flag.String("o", "oui.tsv.gz", "output file")
	flag.Parse()
	var lines []string
	for _, path := range flag.Args() {
		f, err := os.Open(path)
		if err != nil {
			log.Fatal(err)
		}
		rows, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil {
			log.Fatalf("%s: %v", path, err)
		}
		if len(rows) < 1000 {
			log.Fatalf("%s: only %d rows, refusing to build a partial table", path, len(rows))
		}
		for _, r := range rows[1:] {
			name := strings.Join(strings.Fields(r[2]), " ")
			if name != "" && name != "IEEE Registration Authority" && name != "Private" {
				lines = append(lines, r[1]+"\t"+name)
			}
		}
	}
	slices.Sort(lines)
	// A few prefixes were registered twice; keep the first name.
	lines = slices.CompactFunc(lines, func(a, b string) bool {
		pa, _, _ := strings.Cut(a, "\t")
		pb, _, _ := strings.Cut(b, "\t")
		return cmp.Compare(pa, pb) == 0
	})
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	w, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	_, err = w.Write([]byte(strings.Join(lines, "\n")))
	if err := cmp.Or(err, w.Close(), f.Close()); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d prefixes\n", len(lines))
}
