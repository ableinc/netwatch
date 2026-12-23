// Command demopcap writes a synthetic capture of a small home network covering
// the last hour, for trying the UI without privileges or real traffic:
//
//	go run ./tools/demopcap demo.pcap && netwatch run --read demo.pcap
package main

import (
	"bufio"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/decode"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

type packet struct {
	at   time.Time
	data []byte
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: demopcap FILE")
	}
	now := time.Now()
	var pkts []packet
	// The scenario supplies discovery traffic and alerts, starting an hour ago.
	err := tp.Scenario(func(ts time.Time, _ int, data []byte) error {
		pkts = append(pkts, packet{now.Add(-time.Hour).Add(ts.Sub(tp.ScenarioStart)), data})
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	// Public resolvers stand in for the sites, so that the demo has locations to show.
	sites := []struct{ name, ip string }{{"www.example.com", "93.184.216.34"}, {"cdn.example.net", "1.1.1.1"}, {"mail.example.org", "9.9.9.9"}, {"updates.example.com", "8.8.8.8"}}
	rnd := rand.New(rand.NewPCG(1, 2))
	port := uint16(41000)
	joined := map[tp.Host]int{tp.Phone: 21, tp.Extender: 23, tp.TV: 23, tp.Tablet: 23} // minutes, as in the scenario
	for minute := range 60 {
		for _, h := range []tp.Host{tp.Laptop, tp.Phone, tp.NAS, tp.TV, tp.Tablet} {
			if minute < joined[h] {
				continue
			}
			site := sites[rnd.IntN(len(sites))]
			at := now.Add(time.Duration(minute-60)*time.Minute + time.Duration(rnd.IntN(50))*time.Second)
			port++
			remote := tp.Host{MAC: tp.Router.MAC, IP: netip.MustParseAddr(site.ip)}
			for i, f := range tp.Conn(h, remote, port, 443, tp.TLSClientHello(site.name, "h2"), make([]byte, 2000+rnd.IntN(200000)), make([]byte, 500+rnd.IntN(60000))) {
				pkts = append(pkts, packet{at.Add(time.Duration(i) * time.Millisecond), f})
			}
		}
		for _, h := range []tp.Host{tp.Laptop, tp.Camera, tp.NAS, tp.Phone, tp.Router, tp.Extender, tp.TV, tp.Tablet} {
			if minute >= joined[h] {
				pkts = append(pkts, packet{now.Add(time.Duration(minute-60)*time.Minute + 55*time.Second), tp.ARP(1, h, tp.Router.IP)})
			}
		}
	}
	slices.SortStableFunc(pkts, func(a, b packet) int { return a.at.Compare(b.at) })
	f, err := os.Create(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	w, err := capture.NewPcapWriter(bw, decode.LinkEthernet)
	for _, p := range pkts {
		if err == nil {
			err = w.Write(p.at, len(p.data), p.data)
		}
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d packets\n", len(pkts))
}
