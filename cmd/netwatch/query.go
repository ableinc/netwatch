package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ableinc/netwatch/internal/api"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/engine"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
)

func dbPath(c *config.Config) string { return filepath.Join(c.StateDir, "netwatch.db") }

func openDB(ctx context.Context, c *config.Config) (*store.Store, error) {
	return store.OpenReadOnly(ctx, dbPath(c))
}

// loadDevices reads the inventory. The stored online flag is only as fresh as
// the last run, so it is recomputed.
func loadDevices(ctx context.Context, c *config.Config, s *store.Store) ([]discovery.Device, error) {
	ds, err := s.Devices(ctx)
	for i := range ds {
		ds[i].Online = time.Since(ds[i].LastSeen) < c.Discovery.OfflineAfter
	}
	return ds, err
}

// findDevice accepts an id, MAC, IP address, label or hostname.
func findDevice(ds []discovery.Device, q string) (*discovery.Device, error) {
	var found []*discovery.Device
	ip, _ := netip.ParseAddr(q)
	for i := range ds {
		d := &ds[i]
		if strings.EqualFold(d.ID, q) {
			return d, nil
		}
		match := q != "" && (slices.Contains(d.Former, strings.ToLower(q)) || strings.EqualFold(d.Label, q) || strings.EqualFold(d.Hostname, q))
		for _, a := range d.Addrs {
			match = match || a.IP == ip
		}
		if match {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no device matches %q", q)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("%q matches %d devices; use the ID shown by netwatch devices", q, len(found))
}

func cmdDevices(ctx context.Context, args []string, out io.Writer) error {
	f := newFlags("devices")
	online := f.Bool("online", false, "only devices that are online")
	c, err := f.load(args)
	if err != nil {
		return err
	}
	s, err := openDB(ctx, c)
	if err != nil {
		return err
	}
	defer s.Close()
	all, err := loadDevices(ctx, c, s)
	if err != nil {
		return err
	}
	ds := []discovery.Device{}
	for _, d := range all {
		if d.Online || !*online {
			ds = append(ds, d)
		}
	}
	if f.json {
		return printJSON(out, ds)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	names := map[string]string{} // of all devices, as a relay may be offline
	behind := false
	for i := range all {
		names[all[i].ID] = cmp.Or(all[i].Label, all[i].Hostname)
	}
	for i := range ds {
		behind = behind || ds[i].Via != ""
	}
	head := "STATUS\tNAME\tID\tADDRESS\tVENDOR\tTYPE\tLAST SEEN"
	if behind {
		head += "\tBEHIND"
	}
	fmt.Fprintln(w, head)
	for i := range ds {
		d := &ds[i]
		status, addr := "offline", ""
		if d.Online {
			status = "online"
		}
		if len(d.Addrs) > 0 {
			addr = d.Addrs[0].IP.String()
		}
		vendor := d.Vendor
		if d.RandomMAC {
			vendor = "(randomized MAC)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s", status, names[d.ID], d.ID, addr, vendor, d.Type, d.LastSeen.Local().Format("2006-01-02 15:04"))
		if d.Via != "" {
			fmt.Fprint(w, "\t"+cmp.Or(names[d.Via], d.Via))
		}
		fmt.Fprintln(w)
	}
	return w.Flush()
}

// flowFlags adds the flow selection flags shared by flows and export.
func flowFlags(f *flags) func(context.Context, *config.Config, *store.Store) (store.FlowQuery, error) {
	device := f.String("device", "", "only flows of this device (MAC, IP, label or hostname)")
	since := f.Duration("since", 24*time.Hour, "how far back to look")
	app := f.String("app", "", "only this protocol, e.g. https or dns")
	enc := f.String("encrypted", "", "only flows that are encrypted: yes, no or unknown")
	text := f.String("search", "", "only flows whose address, domain or process contains this")
	return func(ctx context.Context, c *config.Config, s *store.Store) (store.FlowQuery, error) {
		q := store.FlowQuery{Filter: flows.Filter{App: *app, Encrypted: *enc, Text: *text}, Since: time.Now().Add(-*since)}
		if *enc != "" && *enc != "yes" && *enc != "no" && *enc != "unknown" {
			return q, fmt.Errorf("--encrypted: want yes, no or unknown, got %q", *enc)
		}
		if *device != "" {
			ds, err := loadDevices(ctx, c, s)
			if err != nil {
				return q, err
			}
			d, err := findDevice(ds, *device)
			if err != nil {
				return q, err
			}
			q.Device = d.ID
		}
		return q, nil
	}
}

func cmdFlows(ctx context.Context, args []string, out io.Writer) error {
	f := newFlags("flows")
	query := flowFlags(f)
	limit := f.Int("limit", 50, "maximum number of flows")
	c, err := f.load(args)
	if err != nil {
		return err
	}
	s, err := openDB(ctx, c)
	if err != nil {
		return err
	}
	defer s.Close()
	q, err := query(ctx, c, s)
	if err != nil {
		return err
	}
	q.Limit = *limit
	fl, err := s.Flows(ctx, q)
	if err != nil {
		return err
	}
	if f.json {
		return printJSON(out, fl)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "LAST\tCLIENT\tSERVER\tDOMAIN\tPROTO\tENCRYPTED\tSENT\tRECEIVED\tPROCESS")
	for _, r := range fl {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s/%s\t%s\t%d\t%d\t%s\n", r.Last.Local().Format("01-02 15:04:05"), netip.AddrPortFrom(r.Client, r.ClientPort), netip.AddrPortFrom(r.Server, r.ServerPort),
			r.Domain, r.App, r.Transport, r.Encrypted, r.BytesOut, r.BytesIn, r.Process)
	}
	return w.Flush()
}

func cmdExport(ctx context.Context, args []string, out io.Writer) (err error) {
	f := newFlags("export")
	query := flowFlags(f)
	what := f.String("what", "flows", "what to export: flows or devices")
	format := f.String("format", "json", "json or csv")
	path := f.String("o", "", "output `file` (default standard output)")
	c, err := f.load(args)
	if err != nil {
		return err
	}
	if f.json {
		*format = "json"
	}
	if (*format != "json" && *format != "csv") || (*what != "flows" && *what != "devices") {
		return errors.New("--format must be json or csv, and --what must be flows or devices")
	}
	s, err := openDB(ctx, c)
	if err != nil {
		return err
	}
	defer s.Close()
	q, err := query(ctx, c, s)
	if err != nil {
		return err
	}
	if *path != "" {
		file, ferr := os.OpenFile(*path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if ferr != nil {
			return ferr
		}
		defer func() { err = errors.Join(err, file.Close()) }()
		out = file
	}
	if *what == "devices" {
		ds, err := loadDevices(ctx, c, s)
		if err != nil {
			return err
		}
		if *format == "json" {
			return printJSON(out, ds)
		}
		return api.WriteDevicesCSV(out, ds)
	}
	fw := api.NewFlowWriter(out, *format)
	if err := s.EachFlow(ctx, q, fw.Write); err != nil {
		return err
	}
	return fw.Close()
}

// client talks to a running netwatch on this host.
type client struct{ base, token string }

func newClient(c *config.Config) (*client, error) {
	token := c.Web.Token
	if token == "" {
		b, err := os.ReadFile(api.TokenPath(c.StateDir))
		if err != nil {
			return nil, fmt.Errorf("reading the access token (is netwatch running, and may you read its state directory?): %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	host, port, err := net.SplitHostPort(c.Web.Listen)
	if err != nil {
		return nil, err
	}
	if a, err := netip.ParseAddr(host); host == "" || err == nil && a.IsUnspecified() {
		host = "127.0.0.1"
	}
	return &client{"http://" + net.JoinHostPort(host, port) + "/api/v1/", token}, nil
}

func (c *client) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contacting the running netwatch: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		var e struct {
			Error string `json:"error"`
		}
		_ = json.UnmarshalRead(io.LimitReader(resp.Body, 1<<16), &e)
		return nil, fmt.Errorf("%s: %s", resp.Status, e.Error)
	}
	return resp, nil
}

func (c *client) call(ctx context.Context, method, path string, body, v any) error {
	resp, err := c.do(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if v == nil {
		return nil
	}
	return json.UnmarshalRead(resp.Body, v)
}

func cmdPcap(ctx context.Context, args []string, out io.Writer) error {
	f := newFlags("pcap")
	device := f.String("device", "", "device to record: MAC, IP, label or hostname (required)")
	duration := f.Duration("duration", time.Minute, "how long to record")
	path := f.String("o", "", "also copy the recording to this `file`")
	c, err := f.load(args)
	if err != nil {
		return err
	}
	if *device == "" {
		return errors.New("--device is required")
	}
	cl, err := newClient(c)
	if err != nil {
		return err
	}
	var ds []discovery.Device
	if err := cl.call(ctx, "GET", "devices", nil, &ds); err != nil {
		return err
	}
	d, err := findDevice(ds, *device)
	if err != nil {
		return err
	}
	var rec engine.Capture
	if err := cl.call(ctx, "POST", "captures", map[string]any{"device": d.ID, "seconds": int(duration.Seconds())}, &rec); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Recording full packet contents of %s for %s. Press Ctrl-C to stop early.\n", d.DisplayName(), *duration)
	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	bg := context.WithoutCancel(ctx)
	for rec.Active {
		select {
		case <-ctx.Done():
			if err := cl.call(bg, "POST", "captures/"+url.PathEscape(rec.ID)+"/stop", nil, nil); err != nil {
				return err
			}
			ctx = bg
		case <-poll.C:
		}
		var all []engine.Capture
		if err := cl.call(bg, "GET", "captures", nil, &all); err != nil {
			return err
		}
		found := false
		for _, r := range all {
			if r.ID == rec.ID {
				rec, found = r, true
			}
		}
		if !found {
			return errors.New("the recording disappeared from the running netwatch")
		}
	}
	if *path != "" {
		if err := cl.download(bg, rec.ID, *path); err != nil {
			return err
		}
		rec.File = *path
	}
	if f.json {
		return printJSON(out, rec)
	}
	_, err = fmt.Fprintf(out, "%s (%d bytes)\n", rec.File, rec.Bytes)
	return err
}

func (c *client) download(ctx context.Context, id, path string) error {
	resp, err := c.do(ctx, "GET", "captures/"+url.PathEscape(id)+"/file", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, resp.Body)
	return errors.Join(err, file.Close())
}
