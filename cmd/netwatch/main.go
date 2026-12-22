// Command netwatch monitors the devices and traffic of a network you own.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/geoip"
)

// version is set by the Makefile through -ldflags.
var version = ""

const usage = `netwatch - passive network monitor for networks you own or may monitor

Usage: netwatch <command> [flags]

Commands:
  list-interfaces  show the network interfaces you can monitor
  run              capture traffic and serve the web UI
  devices          list known devices
  flows            list recorded flows
  pcap             record one device's full traffic for a limited time (needs a running netwatch)
  export           write recorded flows or devices as JSON or CSV
  config           "config print" shows the effective configuration
  version          print the version

Run "netwatch <command> -h" for flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second signal kills the process the normal way.
	context.AfterFunc(ctx, stop)
	err := dispatch(ctx, os.Args[1:], os.Stdout)
	stop()
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		os.Exit(2) // already reported
	default:
		fmt.Fprintln(os.Stderr, "netwatch:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

func dispatch(ctx context.Context, args []string, out io.Writer) error {
	cmds := map[string]func(context.Context, []string, io.Writer) error{
		"run": cmdRun, "devices": cmdDevices, "flows": cmdFlows, "pcap": cmdPcap, "export": cmdExport, "config": cmdConfig, "version": cmdVersion,
		"list-interfaces": cmdListInterfaces, "--list-interfaces": cmdListInterfaces,
	}
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errUsage
	}
	if h := args[0]; h == "help" || h == "-h" || h == "--help" {
		fmt.Fprint(out, usage)
		return nil
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "netwatch: unknown command %q\n\n%s", args[0], usage)
		return errUsage
	}
	return cmd(ctx, args[1:], out)
}

// flags wraps a flag set whose options map onto config keys.
type flags struct {
	*flag.FlagSet
	path string
	sets [][2]string
	json bool
}

func newFlags(name string) *flags {
	f := &flags{FlagSet: flag.NewFlagSet("netwatch "+name, flag.ContinueOnError)}
	f.StringVar(&f.path, "config", "", "config `file` (default "+config.DefaultPath+" if it exists)")
	f.BoolVar(&f.json, "json", false, "print JSON")
	f.Func("set", "override any setting, as `key=value` (repeatable; see config print)", func(s string) error {
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("want key=value")
		}
		f.sets = append(f.sets, [2]string{k, v})
		return nil
	})
	f.setting("state-dir", "state_dir", "`directory` for the database and token")
	return f
}

// setting adds a string flag for a config key.
func (f *flags) setting(name, key, help string) {
	f.Func(name, help, func(v string) error { f.sets = append(f.sets, [2]string{key, v}); return nil })
}

// toggle adds a boolean flag for a config key.
func (f *flags) toggle(name, key, help string) {
	f.BoolFunc(name, help, func(v string) error { f.sets = append(f.sets, [2]string{key, v}); return nil })
}

// load parses args and returns the resulting configuration.
func (f *flags) load(args []string) (*config.Config, error) {
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, errUsage
	}
	if f.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	c, err := config.Load(f.path, os.Environ())
	if err != nil {
		return nil, err
	}
	for _, s := range f.sets {
		if err := c.Set(s[0], s[1]); err != nil {
			return nil, fmt.Errorf("%s=%s: %w", s[0], s[1], err)
		}
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration:\n%w", err)
	}
	return c, nil
}

func printJSON(w io.Writer, v any) error {
	if err := json.MarshalWrite(w, v, jsontext.WithIndent("  "), json.Deterministic(true)); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w)
	return err
}

func cmdConfig(_ context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "print" {
		fmt.Fprintln(os.Stderr, "usage: netwatch config print [flags]")
		return errUsage
	}
	f := newFlags("config print")
	c, err := f.load(args[1:])
	if err != nil {
		return err
	}
	if f.json {
		m, err := c.Map()
		if err != nil {
			return err
		}
		return printJSON(out, m)
	}
	b, err := c.YAML()
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return err
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "unknown"
}

func cmdVersion(_ context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("netwatch version", flag.ContinueOnError)
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	v := struct {
		Version  string `json:"version"`
		Go       string `json:"go"`
		Platform string `json:"platform"`
		GeoIP    string `json:"geoip_data"`
	}{versionString(), runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH, geoip.Date()}
	if *asJSON {
		return printJSON(out, v)
	}
	_, err := fmt.Fprintf(out, "netwatch %s (%s, %s, GeoIP data %s)\n", v.Version, v.Go, v.Platform, v.GeoIP)
	return err
}
