package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/decode"
)

// netInterface describes a network interface to someone choosing what to monitor.
type netInterface struct {
	Name         string         `json:"name"`
	State        string         `json:"state"` // up, no link or down
	Type         string         `json:"type"`
	SpeedMbps    int            `json:"speed_mbps,omitzero"`
	MAC          string         `json:"mac,omitzero"`
	Addresses    []netip.Prefix `json:"addresses"`
	DefaultRoute bool           `json:"default_route"`
	Supported    bool           `json:"supported"` // netwatch can capture on it
	Hardware     string         `json:"hardware,omitzero"`
	Alias        string         `json:"alias,omitzero"` // set by the administrator
}

func (i *netInterface) description() string {
	var parts []string
	for _, s := range []string{i.Alias, i.Hardware} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if i.DefaultRoute {
		parts = append(parts, "default route")
	}
	if !i.Supported {
		parts = append(parts, "not supported by netwatch")
	}
	return strings.Join(parts, ", ")
}

func cmdListInterfaces(_ context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("netwatch list-interfaces", flag.ContinueOnError)
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	list, err := listInterfaces(os.DirFS("/"))
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(out, list)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATE\tTYPE\tSPEED\tADDRESS\tDESCRIPTION")
	for _, i := range list {
		addr, speed := "-", "-"
		if len(i.Addresses) > 0 {
			addr = i.Addresses[0].String()
			if n := len(i.Addresses) - 1; n > 0 {
				addr += fmt.Sprintf(" (+%d)", n)
			}
		}
		switch {
		case i.SpeedMbps >= 1000:
			speed = strconv.FormatFloat(float64(i.SpeedMbps)/1000, 'g', -1, 64) + " Gb/s"
		case i.SpeedMbps > 0:
			speed = strconv.Itoa(i.SpeedMbps) + " Mb/s"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name, i.State, i.Type, speed, addr, i.description())
	}
	return w.Flush()
}

// listInterfaces returns this machine's interfaces, likely choices first. It
// needs no privileges. root is the file system holding /sys, /proc and /run.
func listInterfaces(root fs.FS) ([]netInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing interfaces: %w", err)
	}
	routes := defaultRoutes(root)
	list := []netInterface{}
	for _, ifi := range ifs {
		i := netInterface{Name: ifi.Name, State: "down", MAC: ifi.HardwareAddr.String(), Addresses: ifacePrefixes(&ifi),
			DefaultRoute: routes[ifi.Name], Supported: capture.Supported(ifi.Name)}
		switch {
		case ifi.Flags&net.FlagRunning != 0:
			i.State = "up"
		case ifi.Flags&net.FlagUp != 0:
			i.State = "no link"
		}
		i.inspect(root, ifi.Index, ifi.Flags&net.FlagLoopback != 0)
		list = append(list, i)
	}
	rank := func(i netInterface) int {
		switch {
		case i.Type == "loopback":
			return 3
		case i.DefaultRoute:
			return 0
		case i.State == "up":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(list, func(a, b netInterface) int { return rank(a) - rank(b) })
	return list, nil
}

// inspect fills in what sysfs and the udev database know. Any part may be
// missing, for example in containers or on OpenWrt.
func (i *netInterface) inspect(root fs.FS, index int, loopback bool) {
	dir := path.Join("sys/class/net", i.Name)
	exists := func(name string) bool { _, err := fs.Stat(root, path.Join(dir, name)); return err == nil }
	read := func(name string) string {
		b, _ := fs.ReadFile(root, name)
		return string(b)
	}
	devtype := field(read(path.Join(dir, "uevent")), "DEVTYPE=")
	names := map[string]string{"bridge": "bridge", "vlan": "VLAN", "bond": "bond", "wireguard": "WireGuard", "wwan": "mobile broadband"}
	switch {
	case loopback:
		i.Type = "loopback"
	case devtype == "wlan" || exists("wireless"):
		i.Type = "Wi-Fi"
	case names[devtype] != "":
		i.Type = names[devtype]
	case exists("tun_flags"):
		i.Type = "tunnel"
	case devtype != "":
		i.Type = devtype
	case exists("device"):
		i.Type = "Ethernet"
	default:
		i.Type = "virtual"
	}
	if n, err := strconv.Atoi(strings.TrimSpace(read(path.Join(dir, "speed")))); err == nil && n > 0 {
		i.SpeedMbps = n
	}
	i.Alias = clean(read(path.Join(dir, "ifalias")))
	if !exists("device") {
		return
	}
	udev := read(fmt.Sprintf("run/udev/data/n%d", index))
	vendor, model := field(udev, "E:ID_VENDOR_FROM_DATABASE="), field(udev, "E:ID_MODEL_FROM_DATABASE=")
	i.Hardware = clean(vendor + " " + model)
	if i.Hardware == "" {
		if link, err := fs.ReadLink(root, path.Join(dir, "device/driver")); err == nil {
			i.Hardware = clean(path.Base(link) + " driver")
		}
	}
}

// clean makes text from devices and administrators safe to print.
func clean(s string) string { return strings.TrimSpace(decode.CleanText([]byte(s), 120)) }

// field returns the rest of the first line that starts with prefix.
func field(text, prefix string) string {
	for line := range strings.Lines(text) {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// defaultRoutes returns the interfaces that carry an IPv4 or IPv6 default route.
func defaultRoutes(root fs.FS) map[string]bool {
	out := map[string]bool{}
	b, _ := fs.ReadFile(root, "proc/net/route")
	for line := range strings.Lines(string(b)) {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if f := strings.Fields(line); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			out[f[0]] = true
		}
	}
	b, _ = fs.ReadFile(root, "proc/net/ipv6_route")
	for line := range strings.Lines(string(b)) {
		// destination prefix-length ... interface; "lo" holds the unreachable route
		if f := strings.Fields(line); len(f) == 10 && strings.Trim(f[0], "0") == "" && f[1] == "00" && f[9] != "lo" {
			out[f[9]] = true
		}
	}
	return out
}
