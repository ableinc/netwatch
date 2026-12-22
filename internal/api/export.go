package api

import (
	"encoding/csv"
	"encoding/json/v2"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/flows"
)

// cell defuses values a spreadsheet would run as a formula. Names in captures
// are chosen by whoever sent the packets.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// FlowWriter writes flows as CSV, or as a JSON array.
type FlowWriter struct {
	csv *csv.Writer
	w   io.Writer
	n   int
}

// NewFlowWriter starts an export in format "csv" or "json".
func NewFlowWriter(w io.Writer, format string) *FlowWriter {
	f := &FlowWriter{w: w}
	if format == "csv" {
		f.csv = csv.NewWriter(w)
		_ = f.csv.Write([]string{"start", "last", "direction", "transport", "app", "encrypted", "client", "client_port", "client_device", "server", "server_port", "server_device",
			"domain", "domain_source", "bytes_out", "bytes_in", "packets_out", "packets_in", "state", "country", "asn", "as_org", "process", "user", "sensitive"})
	}
	return f
}

// Write adds one flow.
func (f *FlowWriter) Write(r *flows.Record) error {
	f.n++
	if f.csv == nil {
		sep := ",\n"
		if f.n == 1 {
			sep = "[\n"
		}
		if _, err := io.WriteString(f.w, sep); err != nil {
			return err
		}
		return json.MarshalWrite(f.w, r)
	}
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	return f.csv.Write([]string{r.Start.UTC().Format(time.RFC3339), r.Last.UTC().Format(time.RFC3339), r.Direction, r.Transport, cell(r.App), r.Encrypted.String(),
		addr(r.Client), u(uint64(r.ClientPort)), r.ClientDevice, addr(r.Server), u(uint64(r.ServerPort)), r.ServerDevice, cell(r.Domain), r.DomainSrc,
		u(r.BytesOut), u(r.BytesIn), u(r.PktsOut), u(r.PktsIn), r.State, cell(r.Country), u(uint64(r.ASN)), cell(r.ASOrg), cell(r.Process), cell(r.User), r.Sensitive})
}

// Close finishes the export.
func (f *FlowWriter) Close() error {
	if f.csv != nil {
		f.csv.Flush()
		return f.csv.Error()
	}
	end := "\n]\n"
	if f.n == 0 {
		end = "[]\n"
	}
	_, err := io.WriteString(f.w, end)
	return err
}

// WriteDevicesCSV writes the inventory as CSV.
func WriteDevicesCSV(w io.Writer, ds []discovery.Device) error {
	c := csv.NewWriter(w)
	_ = c.Write([]string{"id", "mac", "name", "hostname", "vendor", "type", "random_mac", "addresses", "first_seen", "last_seen", "known", "notes", "via"})
	for i := range ds {
		d := &ds[i]
		var ips []string
		for _, a := range d.Addrs {
			ips = append(ips, a.IP.String())
		}
		_ = c.Write([]string{d.ID, d.MAC, cell(d.Label), cell(d.Hostname), cell(d.Vendor), d.Type, strconv.FormatBool(d.RandomMAC), strings.Join(ips, " "),
			d.FirstSeen.UTC().Format(time.RFC3339), d.LastSeen.UTC().Format(time.RFC3339), strconv.FormatBool(d.Known), cell(d.Notes), d.Via})
	}
	c.Flush()
	return c.Error()
}
